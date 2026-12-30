"""Same-origin restricted interactive browser sessions for ``browser_inspect``.

Playwright is an optional dependency.  When it (or its Chromium build) is not
available the manager raises :class:`BrowserUnavailableError` with installation
instructions instead of crashing the process.

Security boundaries:
- Only ``http(s)://localhost``, ``127.0.0.1`` and ``[::1]`` URLs are accepted.
- Credentials in URLs and backslashes are rejected (reuses ``web_check._origin``).
- Every request in a session is routed and only same-origin requests to the
  current local target are allowed; redirects leaving that origin are blocked.
- WebSockets and popup pages are blocked.
- Console/network buffers are bounded; network entries never store headers.
- All returned text goes through ``redact_secrets`` and counts are reported in
  ``secrets_redacted`` / ``secrets_redacted_total``.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import inspect
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from forge_agent.core.redaction import redact_secrets
from forge_agent.core.web_check import _origin
from forge_agent.sandbox.local import (
    attach_windows_process_job,
    build_scrubbed_env,
    kill_process_tree,
)

ALLOWED_BROWSER_ACTIONS: tuple[str, ...] = (
    "open",
    "click",
    "fill",
    "snapshot",
    "console",
    "network",
    "screenshot",
    "close",
)
LOCAL_BROWSER_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

MAX_SNAPSHOT_CHARS = 8000
MAX_SNAPSHOT_ELEMENTS = 200
_MAX_CONSOLE_TEXT = 2000
_MAX_NETWORK_URL = 2000
_MAX_FAILURE_TEXT = 500
_MAX_SELECTOR_CHARS = 500
_DEFAULT_TIMEOUT_MS = 5000
_MIN_TIMEOUT_MS = 250
_MAX_TIMEOUT_MS = 30000
_MAX_SCREENSHOT_BYTES = 8 * 1024 * 1024
_SHOT_COUNTS_FILENAME = ".counts.json"
_SHOT_COUNTS_LOCK = threading.RLock()
_SENSITIVE_INPUT_RE = re.compile(
    r"(?:"
    r"password|passwd|passcode|passphrase|pass[_\- ]?word|pass[_\- ]?wd|(?<![a-z])pwd(?![a-z])|"
    r"token|secret|api[_\- ]?key|apikey|credential|private[_\- ]?key|access[_\- ]?key|secret[_\- ]?key|"
    r"authorization|auth[_\- ]?(?:key|token|code|secret)|(?<![a-z])auth(?![a-z])|"
    r"session[_\- ]?(?:id|key|token)?|cookie|"
    r"(?<![a-z])otp(?![a-z])|(?<![a-z])pin(?![a-z])|"
    r"cvv|cvc|credit[_\- ]?card|card[_\- ]?number|social[_\- ]?security"
    r")",
    re.IGNORECASE,
)

_INSTALL_HINT = (
    "Interactive browser support requires Playwright. Install it with: "
    "pip install playwright && python -m playwright install chromium"
)

_SNAPSHOT_JS = r"""
() => {
  const isVisible = (el) => {
    try {
      const style = window.getComputedStyle(el);
      if (!style || style.display === 'none' || style.visibility === 'hidden') return false;
      if (parseFloat(style.opacity || '1') <= 0) return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    } catch (e) {
      return false;
    }
  };
  const selector = 'a,button,input,select,textarea,form,[role],[data-action],[onclick],[tabindex],[contenteditable="true"]';
  const out = [];
  const seen = new Set();
  for (const el of document.querySelectorAll(selector)) {
    if (seen.has(el) || !isVisible(el)) continue;
    seen.add(el);
    const tag = el.tagName.toLowerCase();
    let role = el.getAttribute('role') || '';
    if (!role) {
      if (tag === 'button') role = 'button';
      else if (tag === 'a') role = 'link';
      else if (tag === 'select') role = 'combobox';
      else if (tag === 'textarea') role = 'textbox';
      else if (tag === 'form') role = 'form';
      else if (tag === 'input') {
        const t = (el.getAttribute('type') || 'text').toLowerCase();
        if (t === 'checkbox') role = 'checkbox';
        else if (t === 'radio') role = 'radio';
        else if (t === 'submit' || t === 'button' || t === 'reset') role = 'button';
        else role = 'textbox';
      }
    }
    const rawText = (el.innerText || el.textContent || '').trim().replace(/\s+/g, ' ');
    const label = el.getAttribute('aria-label') || el.getAttribute('placeholder') || '';
    let value = '';
    let value_redacted = false;
    if (el.value !== undefined && tag !== 'button') {
      if (el.type === 'password') {
        if (String(el.value || '').length > 0) {
          value = '[REDACTED:sensitive_input]';
          value_redacted = true;
        }
      } else {
        value = String(el.value || '');
      }
    }
    out.push({
      tag: tag.slice(0, 30),
      text: (rawText || label || '').slice(0, 160),
      id: (el.id || '').slice(0, 100),
      name: (el.getAttribute('name') || '').slice(0, 100),
      data_action: (el.getAttribute('data-action') || '').slice(0, 100),
      role: role.slice(0, 50),
      type: (el.getAttribute('type') || '').slice(0, 50),
      placeholder: (el.getAttribute('placeholder') || '').slice(0, 100),
      aria_label: (el.getAttribute('aria-label') || '').slice(0, 100),
      autocomplete: (el.getAttribute('autocomplete') || '').slice(0, 50),
      href: tag === 'a' ? (el.getAttribute('href') || '').slice(0, 200) : '',
      value: value.slice(0, 120),
      value_redacted: value_redacted,
      disabled: !!el.disabled,
    });
    if (out.length >= 200) break;
  }
  return out;
}
"""


class BrowserPolicyError(ValueError):
    """Raised when a browser request violates the local-only policy."""


class BrowserUnavailableError(RuntimeError):
    """Raised when Playwright or its Chromium build is unavailable."""


class _ActionError(RuntimeError):
    """Internal: recoverable per-action failure returned as ``ok=False``."""


def validate_local_url(url: str) -> tuple[str, str, int]:
    """Validate a local-only HTTP(S) URL and return its ``(scheme, host, port)``.

    Reuses :func:`forge_agent.core.web_check._origin` for the hard whitelist:
    scheme in ``http/https``, hostname in ``localhost/127.0.0.1/::1``, no
    embedded credentials and no backslashes.
    """
    if not isinstance(url, str):
        raise BrowserPolicyError("A local HTTP(S) URL string is required")
    raw = url.strip()
    if not raw:
        raise BrowserPolicyError("A local HTTP(S) URL is required")
    if len(raw) > 2048:
        raise BrowserPolicyError("URL is too long (max 2048 characters)")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise BrowserPolicyError("URL contains control characters")
    try:
        parts = urlsplit(raw)
        explicit_port = parts.port
    except ValueError as exc:
        raise BrowserPolicyError(
            "Blocked non-local URL. Only http(s)://localhost, 127.0.0.1 or [::1] "
            "without credentials are allowed"
        ) from exc
    if explicit_port == 0:
        raise BrowserPolicyError("Port 0 is not allowed")
    try:
        scheme, host, port = _origin(raw)
    except ValueError as exc:
        raise BrowserPolicyError(
            "Blocked non-local URL. Only http(s)://localhost, 127.0.0.1 or [::1] "
            "without credentials are allowed"
        ) from exc
    if parts.hostname not in LOCAL_BROWSER_HOSTS or parts.scheme not in {"http", "https"}:
        raise BrowserPolicyError(
            "Blocked non-local URL. Only http(s)://localhost, 127.0.0.1 or [::1] are allowed"
        )
    if parts.username is not None or parts.password is not None or "\\" in raw:
        raise BrowserPolicyError("URL credentials and backslashes are not allowed")
    return scheme, host, port


def is_allowed_local_url(url: str) -> bool:
    """Return True when ``url`` passes the hard local-only whitelist."""
    try:
        validate_local_url(url)
        return True
    except BrowserPolicyError:
        return False


def playwright_available() -> bool:
    """Return True when the optional ``playwright`` package is importable."""
    try:
        return importlib.util.find_spec("playwright.async_api") is not None
    except Exception:
        return False


def _clamp_timeout(value: Any) -> int:
    try:
        timeout = int(float(value))
    except (TypeError, ValueError):
        timeout = _DEFAULT_TIMEOUT_MS
    return max(_MIN_TIMEOUT_MS, min(_MAX_TIMEOUT_MS, timeout))


def _sanitize_identifier(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or ""))[:64].strip("._-")
    return cleaned or "session"


def _png_dimensions(raw: bytes) -> tuple[int, int]:
    if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR":
        width, height = struct.unpack(">II", raw[16:24])
        return int(width), int(height)
    return 0, 0


def _is_link_or_junction(path: Path) -> bool:
    """Return True when ``path`` is a symlink, Windows junction or reparse point."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    try:
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and is_junction():
            return True
    except OSError:
        pass
    if os.name == "nt":
        try:
            st = os.lstat(path)
            if getattr(st, "st_file_attributes", 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
                return True
        except OSError:
            pass
    return False


def _prepare_browser_shots_dir(workspace_root: Path) -> tuple[Path | None, str | None]:
    """Validate the ``.forge/browser_shots`` chain and create it safely.

    Symlinks/junctions are refused at every path component we own so a crafted
    workspace cannot redirect screenshot or counter writes outside the
    workspace.  The final resolved path must also stay inside the workspace.
    """
    try:
        ws = Path(workspace_root).resolve(strict=True)
    except OSError as exc:
        return None, f"Screenshot workspace is not accessible: {exc}"
    forge_dir = ws / ".forge"
    shots_dir = forge_dir / "browser_shots"
    expected_forge = ws / ".forge"
    expected_shots = expected_forge / "browser_shots"
    for candidate, expected, label in (
        (forge_dir, expected_forge, ".forge"),
        (shots_dir, expected_shots, "browser_shots"),
    ):
        if os.path.lexists(candidate):
            if _is_link_or_junction(candidate):
                return None, f"Screenshot directory escapes the workspace (symlink/junction: {label})"
            if not candidate.is_dir():
                return None, f"Screenshot path is not a directory: {label}"
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            return None, f"Cannot resolve screenshot directory {label}: {exc}"
        if resolved != expected or not resolved.is_relative_to(ws):
            return None, f"Screenshot directory escapes the workspace ({label})"
    try:
        shots_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return None, f"Cannot create screenshot directory: {exc}"
    # Re-verify after creation to close check-then-create races.
    for candidate, expected, label in (
        (forge_dir, expected_forge, ".forge"),
        (shots_dir, expected_shots, "browser_shots"),
    ):
        if _is_link_or_junction(candidate):
            return None, f"Screenshot directory escapes the workspace (symlink/junction: {label})"
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            return None, f"Cannot verify screenshot directory {label}: {exc}"
        if resolved != expected or not resolved.is_relative_to(ws):
            return None, f"Screenshot directory escapes the workspace ({label})"
    return shots_dir, None


def _shot_counts_path(shots_dir: Path) -> tuple[Path | None, str | None]:
    path = shots_dir / _SHOT_COUNTS_FILENAME
    if os.path.lexists(path) and _is_link_or_junction(path):
        return None, "Screenshot counts file is a symlink/junction; refusing to use it"
    if os.path.lexists(path) and not path.is_file():
        return None, "Screenshot counts path is not a regular file"
    return path, None


def _read_shot_counts(counts_path: Path) -> dict[str, int]:
    if not counts_path.exists():
        return {}
    try:
        data = json.loads(counts_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    counts: dict[str, int] = {}
    for key, value in data.items():
        if isinstance(key, str):
            try:
                counts[key] = max(0, int(value))
            except (TypeError, ValueError):
                continue
    return counts


def _write_shot_counts(counts_path: Path, counts: dict[str, int]) -> None:
    tmp = counts_path.with_name(f"{counts_path.name}.{os.getpid()}.tmp")
    if os.path.lexists(tmp) and _is_link_or_junction(tmp):
        raise OSError("Screenshot counts temporary path is a symlink/junction")
    try:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        payload = json.dumps(counts, ensure_ascii=False, sort_keys=True).encode("utf-8")
        with open(tmp, "xb") as handle:
            handle.write(payload)
        if os.path.lexists(counts_path) and _is_link_or_junction(counts_path):
            raise OSError("Screenshot counts file became a symlink before commit")
        os.replace(tmp, counts_path)
    except Exception:
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _find_driver_proc(pw_obj: Any) -> Any:
    """Best-effort lookup of Playwright's bundled Node driver process."""
    if pw_obj is None:
        return None
    candidates: list[Any] = []
    stop = getattr(pw_obj, "stop", None)
    owner = getattr(stop, "__self__", None)
    if owner is not None:
        candidates.append(owner)
    impl = getattr(pw_obj, "_impl_obj", None)
    if impl is not None:
        candidates.append(impl)
        conn = getattr(impl, "_connection", None)
        if conn is not None:
            candidates.append(conn)
    for candidate in candidates:
        client = getattr(candidate, "_client", None)
        for holder in (client, candidate):
            if holder is None:
                continue
            transport = getattr(holder, "_transport", None)
            proc = getattr(transport, "_proc", None)
            if proc is not None:
                return proc
    return None


def _list_descendant_pids(root_pid: int | None) -> list[int]:
    """Return descendant PIDs of ``root_pid`` using OS process tables (best effort)."""
    if not root_pid:
        return []
    children: dict[int, list[int]] = {}
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class _ProcessEntry32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260),
                ]

            k32 = ctypes.windll.kernel32
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            snapshot = k32.CreateToolhelp32Snapshot(0x00000002, 0)
            invalid = ctypes.c_void_p(-1).value
            if snapshot and snapshot != invalid:
                try:
                    entry = _ProcessEntry32W()
                    entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
                    ok = k32.Process32FirstW(snapshot, ctypes.byref(entry))
                    while ok:
                        children.setdefault(int(entry.th32ParentProcessID), []).append(
                            int(entry.th32ProcessID)
                        )
                        ok = k32.Process32NextW(snapshot, ctypes.byref(entry))
                finally:
                    k32.CloseHandle(snapshot)
        else:
            proc_root = Path("/proc")
            if proc_root.is_dir():
                for entry in proc_root.iterdir():
                    if not entry.name.isdigit():
                        continue
                    try:
                        stat = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
                        close_paren = stat.rfind(")")
                        fields = stat[close_paren + 2 :].split()
                        ppid = int(fields[1])
                        children.setdefault(ppid, []).append(int(entry.name))
                    except Exception:
                        continue
            else:
                out = subprocess.run(
                    ["ps", "-axo", "pid=,ppid="],
                    capture_output=True,
                    text=True,
                    timeout=3,
                ).stdout
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                        children.setdefault(int(parts[1]), []).append(int(parts[0]))
    except Exception:
        return []
    result: list[int] = []
    queue = [int(root_pid)]
    seen = {int(root_pid)}
    while queue:
        current = queue.pop(0)
        for child in children.get(current, []):
            if child not in seen:
                seen.add(child)
                result.append(child)
                queue.append(child)
    return result


def _force_kill_pid_sync(pid: int | None) -> None:
    if not pid:
        return
    pid = int(pid)
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            k32 = ctypes.windll.kernel32
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            k32.TerminateProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
            if handle:
                try:
                    k32.TerminateProcess(handle, 1)
                finally:
                    k32.CloseHandle(handle)
        except Exception:
            pass
    else:
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


def _force_kill_sync(proc: Any, extra_pids: list[int] | None = None) -> None:
    """Synchronous last-resort process-tree kill used during cancellation."""
    for extra_pid in reversed(list(extra_pids or [])):
        _force_kill_pid_sync(extra_pid)
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    if not pid:
        return
    if getattr(proc, "returncode", 0) is not None:
        return
    if sys.platform == "win32":
        _force_kill_pid_sync(pid)
    else:
        try:
            os.killpg(pid, signal.SIGKILL)
        except Exception:
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass


_PROXY_ENV_KEYS: frozenset[str] = frozenset(
    {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
)


def _scrubbed_browser_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Scrubbed env for the Playwright driver and Chromium, minus proxy variables.

    Local-only debugging must never be routed through an ambient HTTP(S)/ALL
    proxy; Chromium is additionally launched with ``--no-proxy-server``.
    """
    env = build_scrubbed_env(extra)
    for key in list(env.keys()):
        if str(key).upper() in _PROXY_ENV_KEYS:
            env.pop(key, None)
    return env


async def _await_cleanup(awaitable: Any) -> bool:
    """Run a cleanup awaitable to completion even when the caller is cancelled.

    The awaitable runs in its own shielded task; cancellation of the caller is
    observed and reported via the return value (``True`` when cancelled) so the
    caller can re-raise ``CancelledError`` only after the cleanup finished.
    Cleanup exceptions are consumed.  This prevents cancellation from leaving
    a half-closed context/browser while holding a manager lock.
    """
    task: asyncio.Future[Any] = asyncio.ensure_future(awaitable)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
            continue
        except BaseException:
            break
    if task.done() and not task.cancelled():
        try:
            task.exception()
        except BaseException:
            pass
    return cancelled


async def _start_playwright_scrubbed() -> Any:
    """Start Playwright with a scrubbed environment for its Node driver.

    Playwright's transport resolves ``get_driver_env`` when spawning the Node
    driver.  We temporarily install a scrubbed factory on the transport module
    and restore it once the driver is up.  Global ``os.environ`` is never
    cleared or mutated, so cancellation or concurrent tasks cannot observe a
    half-scrubbed process environment.
    """
    try:
        from playwright.async_api import async_playwright
    except Exception as exc:
        raise BrowserUnavailableError(_INSTALL_HINT) from exc

    transport_mod: Any = None
    original_env_fn: Any = None
    patched = False
    try:
        import playwright._impl.transport as transport_mod  # type: ignore[no-redef]
        from playwright._repo_version import version as pw_version

        original_env_fn = transport_mod.get_driver_env

        def _scrubbed_driver_env() -> dict[str, str]:
            return _scrubbed_browser_env(
                {
                    "PW_LANG_NAME": "python",
                    "PW_LANG_NAME_VERSION": f"{sys.version_info.major}.{sys.version_info.minor}",
                    "PW_CLI_DISPLAY_VERSION": pw_version,
                }
            )

        transport_mod.get_driver_env = _scrubbed_driver_env
        patched = True
    except Exception:
        transport_mod = None
        original_env_fn = None

    start_task: asyncio.Future[Any] | None = None
    try:
        manager = async_playwright()
        start_task = asyncio.ensure_future(manager.start())
        return await asyncio.shield(start_task)
    except BaseException:
        # Cancellation while the driver is starting must not leak it: let startup
        # settle, then stop/force-kill the freshly created driver before re-raising.
        async def _cleanup_failed_start() -> None:
            if start_task is None:
                return
            try:
                if not start_task.done():
                    await asyncio.wait_for(asyncio.shield(start_task), timeout=10.0)
                if (
                    start_task.done()
                    and not start_task.cancelled()
                    and start_task.exception() is None
                ):
                    pw_obj = start_task.result()
                    proc = _find_driver_proc(pw_obj)
                    descendants = (
                        _list_descendant_pids(getattr(proc, "pid", None))
                        if proc is not None
                        else []
                    )
                    try:
                        await asyncio.wait_for(pw_obj.stop(), timeout=0.3)
                    except BaseException:
                        pass
                    _force_kill_sync(proc, descendants)
                    if proc is not None:
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=0.5)
                        except BaseException:
                            pass
            except BaseException:
                pass

        await _await_cleanup(_cleanup_failed_start())
        raise
    finally:
        if patched and transport_mod is not None and original_env_fn is not None:
            try:
                transport_mod.get_driver_env = original_env_fn
            except Exception:
                pass


class BrowserSession:
    """One browser context/page bound to a single session key and workspace."""

    def __init__(
        self,
        session_id: str,
        workspace_root: Path,
        *,
        manager: "BrowserSessionManager",
        console_limit: int = 200,
        network_limit: int = 100,
        max_screenshots: int = 10,
        max_screenshot_bytes: int | None = None,
    ) -> None:
        self.session_id = str(session_id)
        self.workspace_root = Path(workspace_root).resolve()
        self._manager = manager
        self.console_limit = max(1, int(console_limit))
        self.network_limit = max(1, int(network_limit))
        self.max_screenshots = max(0, int(max_screenshots))
        self.max_screenshot_bytes = (
            _MAX_SCREENSHOT_BYTES
            if max_screenshot_bytes is None
            else max(0, int(max_screenshot_bytes))
        )
        self.console_entries: deque[dict[str, Any]] = deque(maxlen=self.console_limit)
        self.network_entries: deque[dict[str, Any]] = deque(maxlen=self.network_limit)
        self.context: Any = None
        self.page: Any = None
        self.origin: tuple[str, str, int] | None = None
        self.closed = False
        self.last_used_at = time.monotonic()
        self.blocked_requests = 0
        self.secrets_redacted_total = 0
        self._console_seq = 0
        self._network_seq = 0
        self._shot_count = 0
        self._timeout_ms = _DEFAULT_TIMEOUT_MS
        # Plan Mode opens are read-only: only same-origin GET/HEAD/OPTIONS are
        # allowed until an approved click/fill interaction unlocks mutations.
        self._allow_mutations = False

    @property
    def busy_count(self) -> int:
        """Active or queued manager operations for this session's key."""
        counts = getattr(self._manager, "_busy_counts", {})
        return int(counts.get(str(self.session_id), 0))

    # ------------------------------------------------------------------ helpers
    def _redact_record(self, text: str) -> str:
        cleaned, count = redact_secrets(text)
        self.secrets_redacted_total += count
        return cleaned

    def _fail(self, action: str, message: str) -> dict[str, Any]:
        cleaned = self._redact_record(str(message)[:2000])
        return {"ok": False, "action": action, "error": cleaned}

    def _base(self, action: str) -> dict[str, Any]:
        return {"ok": True, "action": action}

    def _require_open(self) -> None:
        if self.closed or self.page is None or self.origin is None:
            raise _ActionError("Browser session has no open page; call action='open' first")

    def _assert_page_url_allowed(self, action: str) -> None:
        """Reject an action when the live page already escaped the allowed origin.

        A delayed meta refresh or script navigation (e.g. ``location='data:...'``)
        can move the page off-origin after ``open`` succeeded.  Every
        interaction/read action re-checks the live URL before touching the page.
        """
        if self._page_url_allowed():
            return
        bad_url = self._safe_url()
        self.blocked_requests += 1
        raise _ActionError(
            f"Blocked {action}: current page URL left the allowed local origin "
            f"(origin_escape: {bad_url or 'unknown'})"
        )

    async def _assert_page_url_allowed_checked(self, action: str) -> None:
        """Async escape check that also tears down the polluted context/page.

        ``_assert_page_url_allowed`` stays a pure synchronous check for callers
        that only need the boolean guard.  All browser action paths are async and
        use this checked variant so an escaped page can never be reused and its
        context/routes/listeners are closed before the failure is reported.
        """
        if self._page_url_allowed():
            return
        bad_url = self._safe_url()
        self.blocked_requests += 1
        await self._reset_after_escape()
        raise _ActionError(
            f"Blocked {action}: current page URL left the allowed local origin "
            f"(origin_escape: {bad_url or 'unknown'})"
        )

    def _is_sensitive_input(self, item: dict[str, Any]) -> bool:
        """Return True when element metadata indicates a credential-like field."""
        for key in (
            "name",
            "id",
            "placeholder",
            "type",
            "aria_label",
            "aria-label",
            "ariaLabel",
            "autocomplete",
        ):
            raw = item.get(key)
            if raw is None:
                continue
            text = str(raw)
            if text and _SENSITIVE_INPUT_RE.search(text):
                return True
        return False

    def _validate_selector(self, selector: str) -> str:
        if not isinstance(selector, str):
            raise _ActionError("selector must be a non-empty string")
        sel = selector.strip()
        if not sel:
            raise _ActionError("selector is required for click/fill")
        if len(sel) > _MAX_SELECTOR_CHARS:
            raise _ActionError(f"selector is too long (max {_MAX_SELECTOR_CHARS} characters)")
        if any(ch in sel for ch in ("\r", "\n", "\x00")):
            raise _ActionError("selector contains control characters")
        return sel

    def _page_origin(self) -> tuple[str, str, int] | None:
        if self.page is None:
            return None
        try:
            return _origin(self.page.url)
        except Exception:
            return None

    def _page_url_allowed(self) -> bool:
        return self.origin is not None and self._page_origin() == self.origin

    def _safe_url(self) -> str:
        if self.page is None:
            return ""
        try:
            return self._redact_record(str(self.page.url or "")[:2000])
        except Exception:
            return ""

    async def _safe_title(self) -> str:
        if self.page is None:
            return ""
        try:
            title = str(await self.page.title() or "")
        except Exception:
            return ""
        return self._redact_record(title[:500])

    def _reset_capture(self) -> None:
        self.console_entries.clear()
        self.network_entries.clear()
        self._console_seq = 0
        self._network_seq = 0

    def _console_error_count(self) -> int:
        return sum(1 for e in self.console_entries if e.get("type") in {"error", "pageerror"})

    def _failed_request_count(self) -> int:
        return len(self.network_entries)

    async def _reset_after_escape(self) -> None:
        """Close a context that somehow navigated off-origin; manager rebuilds lazily."""
        self.closed = True
        ctx = self.context
        self.context = None
        self.page = None
        if ctx is not None:
            async def _close_ctx() -> None:
                try:
                    await asyncio.wait_for(ctx.close(), timeout=5.0)
                except BaseException:
                    pass

            cancelled = await _await_cleanup(_close_ctx())
            if cancelled:
                raise asyncio.CancelledError()

    # ------------------------------------------------------------- event hooks
    def _on_console(self, msg: Any) -> None:
        try:
            mtype = str(getattr(msg, "type", "log") or "log").lower()
            if mtype == "warn":
                mtype = "warning"
            if mtype not in {"error", "warning", "log"}:
                return
            raw = str(getattr(msg, "text", "") or "")
            text = self._redact_record(raw[:_MAX_CONSOLE_TEXT])
            self._console_seq += 1
            self.console_entries.append(
                {
                    "seq": self._console_seq,
                    "type": mtype,
                    "text": text,
                    "ts": round(time.time(), 3),
                }
            )
        except Exception:
            pass

    def _on_pageerror(self, error: Any) -> None:
        try:
            raw = (
                f"{type(error).__name__}: {error}"
                if isinstance(error, BaseException)
                else str(error)
            )
            text = self._redact_record(raw[:_MAX_CONSOLE_TEXT])
            self._console_seq += 1
            self.console_entries.append(
                {
                    "seq": self._console_seq,
                    "type": "pageerror",
                    "text": text,
                    "ts": round(time.time(), 3),
                }
            )
        except Exception:
            pass

    def _on_response(self, response: Any) -> None:
        try:
            status = int(response.status)
            if status < 400:
                return
            request = response.request
            self._network_seq += 1
            self.network_entries.append(
                {
                    "seq": self._network_seq,
                    "method": str(getattr(request, "method", "") or "")[:16],
                    "url": self._redact_record(str(getattr(response, "url", "") or "")[:_MAX_NETWORK_URL]),
                    "status": status,
                    "failure": None,
                    "resource_type": str(getattr(request, "resource_type", "") or "")[:32],
                    "ts": round(time.time(), 3),
                }
            )
        except Exception:
            pass

    def _on_requestfailed(self, request: Any) -> None:
        try:
            failure = getattr(request, "failure", None)
            failure_text = self._redact_record(str(failure or "request failed")[:_MAX_FAILURE_TEXT])
            self._network_seq += 1
            self.network_entries.append(
                {
                    "seq": self._network_seq,
                    "method": str(getattr(request, "method", "") or "")[:16],
                    "url": self._redact_record(str(getattr(request, "url", "") or "")[:_MAX_NETWORK_URL]),
                    "status": None,
                    "failure": failure_text,
                    "resource_type": str(getattr(request, "resource_type", "") or "")[:32],
                    "ts": round(time.time(), 3),
                }
            )
        except Exception:
            pass

    async def _close_popup(self, page: Any) -> None:
        try:
            if not page.is_closed():
                await page.close()
        except Exception:
            pass

    def _on_new_page(self, page: Any) -> None:
        try:
            if self.page is not None and page is not self.page:
                asyncio.create_task(self._close_popup(page))
        except Exception:
            pass

    async def _route_handler(self, route: Any) -> None:
        request = route.request
        try:
            target = _origin(request.url)
        except Exception:
            target = None
        method = str(getattr(request, "method", "") or "GET").upper()
        read_only_method = method in {"GET", "HEAD", "OPTIONS"}
        if (
            self.origin is None
            or target != self.origin
            or (not read_only_method and not self._allow_mutations)
        ):
            self.blocked_requests += 1
            try:
                await route.abort()
            except Exception:
                pass
            return
        try:
            response = await route.fetch(max_redirects=0, timeout=self._timeout_ms)
        except Exception:
            try:
                await route.abort()
            except Exception:
                pass
            return
        try:
            status = int(response.status)
            if 300 <= status < 400:
                location = None
                try:
                    location = response.headers.get("location")
                except Exception:
                    location = None
                if location:
                    try:
                        dest = _origin(urljoin(request.url, location))
                    except Exception:
                        dest = None
                    if dest != self.origin:
                        self.blocked_requests += 1
                        try:
                            await route.abort()
                        except Exception:
                            pass
                        return
            await route.fulfill(response=response)
        except Exception:
            try:
                await route.abort()
            except Exception:
                pass

    async def _ws_handler(self, ws: Any) -> None:
        self.blocked_requests += 1
        try:
            result = ws.close()
            if inspect.isawaitable(result):
                await result
        except Exception:
            pass

    # ------------------------------------------------------------------ lifecycle
    async def attach(self, context: Any, page: Any) -> None:
        self.context = context
        self.page = page
        self.closed = False
        self.last_used_at = time.monotonic()
        await context.route("**/*", self._route_handler)
        if hasattr(context, "route_web_socket"):
            try:
                await context.route_web_socket("**/*", self._ws_handler)
            except Exception:
                pass
        try:
            context.on("page", self._on_new_page)
        except Exception:
            pass
        page.on("console", self._on_console)
        page.on("pageerror", self._on_pageerror)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_requestfailed)

    async def close(self) -> None:
        if self.closed and self.context is None and self.page is None:
            return
        self.closed = True
        page, ctx = self.page, self.context
        self.page = None
        self.context = None
        cancelled = False
        if page is not None:
            async def _close_page() -> None:
                try:
                    if not page.is_closed():
                        await asyncio.wait_for(page.close(), timeout=3.0)
                except BaseException:
                    pass

            cancelled = await _await_cleanup(_close_page()) or cancelled
        if ctx is not None:
            async def _close_ctx() -> None:
                try:
                    await asyncio.wait_for(ctx.close(), timeout=5.0)
                except BaseException:
                    pass

            cancelled = await _await_cleanup(_close_ctx()) or cancelled
        if cancelled:
            raise asyncio.CancelledError()

    # -------------------------------------------------------------------- actions
    async def dispatch(
        self,
        action: str,
        *,
        url: str = "",
        selector: str = "",
        text: str = "",
        timeout_ms: Any = _DEFAULT_TIMEOUT_MS,
        full_page: bool = False,
    ) -> dict[str, Any]:
        timeout = _clamp_timeout(timeout_ms)
        self.last_used_at = time.monotonic()
        before = self.secrets_redacted_total
        try:
            if action == "open":
                result = await self._do_open(url, timeout)
            elif action == "click":
                result = await self._do_click(selector, timeout)
            elif action == "fill":
                result = await self._do_fill(selector, text, timeout)
            elif action == "snapshot":
                result = await self._do_snapshot(timeout)
            elif action == "console":
                result = self._do_console()
            elif action == "network":
                result = self._do_network()
            elif action == "screenshot":
                result = await self._do_screenshot(timeout, full_page)
            elif action == "close":
                await self.close()
                result = self._base("close")
                result["closed"] = True
            else:
                raise BrowserPolicyError(f"Unsupported browser action: {action!r}")
        except BrowserPolicyError:
            raise
        except _ActionError as exc:
            result = self._fail(action, str(exc))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            result = self._fail(action, f"{type(exc).__name__}: {exc}")
        result["ok"] = bool(result.get("ok", True))
        result["action"] = action
        result["secrets_redacted"] = self.secrets_redacted_total - before
        result["secrets_redacted_total"] = self.secrets_redacted_total
        result["blocked_requests"] = self.blocked_requests
        self.last_used_at = time.monotonic()
        return result

    async def _do_open(self, url: str, timeout: int) -> dict[str, Any]:
        # Every navigation starts read-only again, even after an earlier
        # approved click/fill unlocked mutations in this session.
        self._allow_mutations = False
        origin = validate_local_url(url)
        if self.closed or self.page is None:
            raise _ActionError("Browser session is closed")
        self.origin = origin
        self._timeout_ms = timeout
        self._reset_capture()
        target = url.strip()
        response = None
        try:
            response = await self.page.goto(target, wait_until="domcontentloaded", timeout=timeout)
            await self.page.wait_for_timeout(100)
        except Exception as exc:
            current: tuple[str, str, int] | None = None
            try:
                current = _origin(self.page.url)
            except Exception:
                current = None
            bad_url = self._safe_url()
            # A failed navigation (including a route-aborted off-origin redirect)
            # leaves Chromium on chrome-error://chromewebdata/.  Discard the
            # context so the manager can lazily recreate it on the next action.
            await self._reset_after_escape()
            if current is not None and current != origin:
                raise BrowserPolicyError(
                    f"Blocked navigation that left the allowed local origin: {bad_url}"
                )
            raise _ActionError(f"Navigation failed: {exc}")
        if not self._page_url_allowed():
            bad_url = self._safe_url()
            await self._reset_after_escape()
            raise BrowserPolicyError(
                f"Blocked navigation that left the allowed local origin: {bad_url}"
            )
        status = None
        if response is not None:
            try:
                status = int(response.status)
            except Exception:
                status = None
        result = self._base("open")
        result.update(
            {
                "url": self._safe_url(),
                "title": await self._safe_title(),
                "status": status,
                "console_errors": self._console_error_count(),
                "failed_requests": self._failed_request_count(),
                "console_count": len(self.console_entries),
                "network_count": len(self.network_entries),
            }
        )
        return result

    async def _verify_after_interaction(self, action_label: str) -> None:
        if not self._page_url_allowed():
            bad_url = self._safe_url()
            await self._reset_after_escape()
            raise BrowserPolicyError(
                f"Blocked {action_label} that left the allowed local origin: {bad_url}"
            )

    def _interaction_result(
        self, action: str, selector: str, console_seq: int, network_seq: int
    ) -> dict[str, Any]:
        new_console = [
            f"[{e.get('type', 'log')}] {e.get('text', '')}"
            for e in self.console_entries
            if int(e.get("seq", 0)) > console_seq and e.get("type") in {"error", "pageerror"}
        ]
        new_failed = [
            dict(e) for e in self.network_entries if int(e.get("seq", 0)) > network_seq
        ]
        result = self._base(action)
        result.update(
            {
                "selector": self._redact_record(selector[:500]),
                "url": self._safe_url(),
                "new_console_errors": new_console,
                "new_failed_requests": new_failed,
                "console_errors": self._console_error_count(),
                "failed_requests": self._failed_request_count(),
            }
        )
        return result

    async def _do_click(self, selector: str, timeout: int) -> dict[str, Any]:
        sel = self._validate_selector(selector)
        self._require_open()
        await self._assert_page_url_allowed_checked("click")
        self._timeout_ms = timeout
        # Reached only after the approval layer allowed this interaction.
        self._allow_mutations = True
        cseq, nseq = self._console_seq, self._network_seq
        try:
            await self.page.locator(sel).click(timeout=timeout)
            # Give async click handlers (fetch -> json -> render/throw) a bounded window
            # to settle so console/network capture does not race fast LLM tool loops.
            try:
                await self.page.wait_for_load_state("networkidle", timeout=1500)
            except Exception:
                pass
            await self.page.wait_for_timeout(250)
            await self._verify_after_interaction("click")
            return self._interaction_result("click", sel, cseq, nseq)
        finally:
            self._allow_mutations = False

    async def _do_fill(self, selector: str, text: str, timeout: int) -> dict[str, Any]:
        sel = self._validate_selector(selector)
        self._require_open()
        await self._assert_page_url_allowed_checked("fill")
        self._timeout_ms = timeout
        value = "" if text is None else str(text)
        if len(value) > 20000:
            raise _ActionError("text is too long (max 20000 characters)")
        # Reached only after the approval layer allowed this interaction.
        self._allow_mutations = True
        cseq, nseq = self._console_seq, self._network_seq
        try:
            await self.page.locator(sel).fill(value, timeout=timeout)
            await self.page.wait_for_timeout(200)
            await self._verify_after_interaction("fill")
            return self._interaction_result("fill", sel, cseq, nseq)
        finally:
            self._allow_mutations = False

    async def _do_snapshot(self, timeout: int) -> dict[str, Any]:
        self._require_open()
        await self._assert_page_url_allowed_checked("snapshot")
        self._timeout_ms = timeout
        try:
            raw_elements = await self.page.evaluate(_SNAPSHOT_JS)
        except Exception as exc:
            raise _ActionError(f"snapshot failed: {exc}") from exc
        await self._assert_page_url_allowed_checked("snapshot")
        if not isinstance(raw_elements, list):
            raw_elements = []
        total = len(raw_elements)
        fields = (
            "tag",
            "text",
            "id",
            "name",
            "data_action",
            "role",
            "type",
            "placeholder",
            "href",
            "value",
        )
        limits = {
            "tag": 30,
            "text": 160,
            "id": 100,
            "name": 100,
            "data_action": 100,
            "role": 50,
            "type": 50,
            "placeholder": 100,
            "href": 200,
            "value": 120,
        }
        elements: list[dict[str, Any]] = []
        masked_inputs = 0
        for item in raw_elements[:MAX_SNAPSHOT_ELEMENTS]:
            if not isinstance(item, dict):
                continue
            entry: dict[str, Any] = {}
            for field in fields:
                raw_val = item.get(field, "")
                if raw_val is None:
                    raw_val = ""
                cleaned = self._redact_record(str(raw_val)[: limits[field]])
                entry[field] = cleaned
            entry["disabled"] = bool(item.get("disabled", False))
            sensitive = bool(item.get("value_redacted") or self._is_sensitive_input(item))
            masked_value = False
            masked_text = False
            if entry["value"] and sensitive:
                if item.get("value_redacted") or not entry["value"].startswith("[REDACTED:"):
                    self.secrets_redacted_total += 1
                entry["value"] = "[REDACTED:sensitive_input]"
                masked_value = True
            is_textbox_like = entry["tag"].lower() == "textarea" or (
                entry["role"].lower() == "textbox" and entry["tag"].lower() != "button"
            )
            if sensitive and is_textbox_like and entry["text"]:
                if not entry["text"].startswith("[REDACTED:"):
                    self.secrets_redacted_total += 1
                entry["text"] = "[REDACTED:sensitive_input]"
                masked_text = True
            if masked_value or masked_text:
                masked_inputs += 1
            elements.append(entry)

        url = self._safe_url()
        title = await self._safe_title()
        header = [f"URL: {url}", f"TITLE: {title}", f"ELEMENTS: {total}"]
        lines: list[str] = []
        kept: list[dict[str, Any]] = []
        marker = "\n...[truncated]"
        used = len("\n".join(header))
        for idx, entry in enumerate(elements):
            parts = [f"[{idx}] {entry['tag']}"]
            if entry["role"]:
                parts.append(f"role={entry['role']}")
            if entry["text"]:
                parts.append(json.dumps(entry["text"], ensure_ascii=False))
            for key in ("id", "name", "data_action", "type", "placeholder", "href", "value"):
                if entry[key]:
                    parts.append(f"{key}={json.dumps(entry[key], ensure_ascii=False)}")
            if entry["disabled"]:
                parts.append("disabled")
            line = " ".join(parts)
            projected_elements = json.dumps(kept + [entry], ensure_ascii=False)
            if used + 1 + len(line) > MAX_SNAPSHOT_CHARS - len(marker) or len(
                projected_elements
            ) > MAX_SNAPSHOT_CHARS - len(marker):
                break
            lines.append(line)
            kept.append(entry)
            used += 1 + len(line)
        truncated = len(kept) < total
        body = "\n".join(header + lines)
        if truncated:
            body += marker
        if len(body) > MAX_SNAPSHOT_CHARS:
            body = body[: MAX_SNAPSHOT_CHARS - len(marker)] + marker
            truncated = True
        body, extra = redact_secrets(body)
        self.secrets_redacted_total += extra
        result = self._base("snapshot")
        result.update(
            {
                "url": url,
                "title": title,
                "snapshot": body,
                "elements": kept,
                "element_count": total,
                "truncated": truncated,
                "sensitive_inputs_masked": masked_inputs,
            }
        )
        return result

    def _do_console(self) -> dict[str, Any]:
        entries = [dict(e) for e in self.console_entries]
        result = self._base("console")
        result.update(
            {
                "entries": entries,
                "count": len(entries),
                "console_errors": self._console_error_count(),
            }
        )
        return result

    def _do_network(self) -> dict[str, Any]:
        entries = [dict(e) for e in self.network_entries]
        result = self._base("network")
        result.update(
            {
                "entries": entries,
                "count": len(entries),
                "failed_requests": len(entries),
            }
        )
        return result

    async def _do_screenshot(self, timeout: int, full_page: bool) -> dict[str, Any]:
        self._require_open()
        await self._assert_page_url_allowed_checked("screenshot")
        ws = self.workspace_root
        key = str(self.session_id)
        with _SHOT_COUNTS_LOCK:
            shots_dir, dir_error = _prepare_browser_shots_dir(ws)
            if shots_dir is None:
                return self._fail(
                    "screenshot",
                    dir_error or "Screenshot directory escapes the workspace",
                )
            counts_path, counts_error = _shot_counts_path(shots_dir)
            if counts_path is None:
                return self._fail(
                    "screenshot",
                    counts_error or "Invalid screenshot counts file",
                )
            counts = _read_shot_counts(counts_path)
            current_count = int(counts.get(key, 0))
            self._shot_count = current_count
            if current_count >= self.max_screenshots:
                return self._fail(
                    "screenshot",
                    f"Screenshot limit reached ({self.max_screenshots} per session)",
                )
        self._timeout_ms = timeout
        page = self.page
        raw = await page.screenshot(
            full_page=bool(full_page), timeout=timeout, animations="disabled"
        )
        if not isinstance(raw, (bytes, bytearray)):
            raise _ActionError("screenshot did not return PNG bytes")
        raw = bytes(raw)
        if len(raw) > self.max_screenshot_bytes:
            return self._fail(
                "screenshot",
                f"Screenshot exceeds maximum size ({len(raw)} bytes > "
                f"{self.max_screenshot_bytes} bytes)",
            )
        width, height = _png_dimensions(raw)
        # The page could have escaped while page.screenshot() was awaiting;
        # tear down the polluted context before committing anything to disk.
        if not self._page_url_allowed():
            bad_url = self._safe_url()
            self.blocked_requests += 1
            await self._reset_after_escape()
            return self._fail(
                "screenshot",
                "Blocked screenshot: current page URL left the allowed local origin "
                f"(origin_escape: {bad_url or 'unknown'})",
            )
        with _SHOT_COUNTS_LOCK:
            shots_dir, dir_error = _prepare_browser_shots_dir(ws)
            if shots_dir is None:
                return self._fail(
                    "screenshot",
                    dir_error or "Screenshot directory escapes the workspace",
                )
            counts_path, counts_error = _shot_counts_path(shots_dir)
            if counts_path is None:
                return self._fail(
                    "screenshot",
                    counts_error or "Invalid screenshot counts file",
                )
            counts = _read_shot_counts(counts_path)
            current_count = int(counts.get(key, 0))
            self._shot_count = current_count
            if current_count >= self.max_screenshots:
                return self._fail(
                    "screenshot",
                    f"Screenshot limit reached ({self.max_screenshots} per session)",
                )
            safe_id = _sanitize_identifier(self.session_id)
            stamp = int(time.time() * 1000)
            target: Path | None = None
            attempts = 0
            while attempts < 100:
                candidate = shots_dir / f"{safe_id}_{stamp}.png"
                if os.path.lexists(candidate):
                    if _is_link_or_junction(candidate):
                        return self._fail(
                            "screenshot",
                            "Screenshot target is a symlink/junction; refusing to overwrite",
                        )
                    stamp += 1
                    attempts += 1
                    continue
                target = candidate
                break
            if target is None:
                return self._fail("screenshot", "Cannot allocate a unique screenshot filename")
            tmp = target.with_name(target.name + ".tmp")
            if os.path.lexists(tmp):
                if _is_link_or_junction(tmp):
                    return self._fail(
                        "screenshot",
                        "Screenshot temporary path is a symlink/junction; refusing to write",
                    )
                try:
                    tmp.unlink()
                except OSError as exc:
                    return self._fail("screenshot", f"Cannot prepare screenshot temp file: {exc}")
            try:
                with open(tmp, "xb") as handle:
                    handle.write(raw)
                if os.path.lexists(target) and _is_link_or_junction(target):
                    raise OSError("Screenshot target became a symlink before commit")
                os.replace(tmp, target)
            except OSError as exc:
                try:
                    if os.path.lexists(tmp):
                        tmp.unlink()
                except OSError:
                    pass
                return self._fail("screenshot", f"Cannot write screenshot: {exc}")
            new_count = current_count + 1
            counts[key] = new_count
            try:
                _write_shot_counts(counts_path, counts)
            except OSError as exc:
                try:
                    if os.path.lexists(target) and not _is_link_or_junction(target):
                        target.unlink()
                except OSError:
                    pass
                return self._fail("screenshot", f"Cannot persist screenshot count: {exc}")
            self._shot_count = new_count
            digest = hashlib.sha256(raw).hexdigest()
            try:
                rel_path = target.relative_to(ws).as_posix()
            except ValueError:
                return self._fail("screenshot", "Screenshot directory escapes the workspace")
            result = self._base("screenshot")
            result.update(
                {
                    "path": rel_path,
                    "width": width,
                    "height": height,
                    "sha256": digest,
                    "bytes": len(raw),
                    "full_page": bool(full_page),
                    "screenshot_count": new_count,
                }
            )
            return result


class BrowserSessionManager:
    """Lazily starts one shared Chromium and at most ``max_browser_contexts`` contexts."""

    def __init__(
        self,
        *,
        max_browser_contexts: int = 2,
        idle_ttl_s: float = 180.0,
        max_screenshots: int = 10,
        max_screenshot_bytes: int | None = None,
        console_limit: int = 200,
        network_limit: int = 100,
    ) -> None:
        self.max_browser_contexts = max(1, int(max_browser_contexts))
        self.idle_ttl_s = max(1.0, float(idle_ttl_s))
        self.max_screenshots = max(0, int(max_screenshots))
        self.max_screenshot_bytes = (
            _MAX_SCREENSHOT_BYTES
            if max_screenshot_bytes is None
            else max(0, int(max_screenshot_bytes))
        )
        self.console_limit = max(1, int(console_limit))
        self.network_limit = max(1, int(network_limit))
        self._sessions: dict[str, BrowserSession] = {}
        self._key_locks: dict[str, asyncio.Lock] = {}
        self._busy_counts: dict[str, int] = {}
        self._state_lock = threading.RLock()
        self._global_lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._playwright: Any = None
        self._browser: Any = None
        self._driver_job: Any = None
        self._reaper_task: asyncio.Task[Any] | None = None

    # ------------------------------------------------------------------ loop guard
    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        loop = asyncio.get_running_loop()
        if self._loop is not None and self._loop is not loop:
            self._abandon_previous_loop_sync()
        if self._loop is not loop:
            self._loop = loop
            self._global_lock = asyncio.Lock()
            with self._state_lock:
                self._key_locks = {}
                self._busy_counts = {}
                self._sessions = {}
            self._reaper_task = None
        return loop

    def _abandon_previous_loop_sync(self) -> None:
        pw, job = self._playwright, self._driver_job
        self._playwright = None
        self._browser = None
        self._driver_job = None
        with self._state_lock:
            self._sessions = {}
            self._key_locks = {}
            self._busy_counts = {}
        self._reaper_task = None
        self._loop = None
        self._global_lock = None
        if job is not None:
            try:
                job.close()
            except Exception:
                pass
        proc = _find_driver_proc(pw)
        if proc is not None:
            descendants = _list_descendant_pids(getattr(proc, "pid", None))
            _force_kill_sync(proc, descendants)

    def _get_session_lock(self, key: str) -> asyncio.Lock:
        with self._state_lock:
            lock = self._key_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._key_locks[key] = lock
            return lock

    def _busy_enter(self, key: str) -> None:
        """Mark ``key`` busy before any await so queued operations are counted."""
        with self._state_lock:
            self._busy_counts[key] = int(self._busy_counts.get(key, 0)) + 1

    def _busy_exit(self, key: str) -> None:
        """Release one busy lease; counts never go negative."""
        with self._state_lock:
            current = int(self._busy_counts.get(key, 0))
            if current <= 1:
                self._busy_counts.pop(key, None)
            else:
                self._busy_counts[key] = current - 1

    def _prune_key_lock(self, key: str) -> None:
        """Remove an idle key lock only when no operation/close is in flight.

        The busy count includes requests waiting to acquire the key lock, so a
        finishing holder must not delete the lock underneath its waiters.
        """
        with self._state_lock:
            if int(self._busy_counts.get(key, 0)) > 0:
                return
            session = self._sessions.get(key)
            if session is not None and not bool(getattr(session, "closed", False)):
                return
            lock = self._key_locks.get(key)
            if lock is not None and not lock.locked():
                self._key_locks.pop(key, None)

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        connected = False
        if self._browser is not None:
            try:
                connected = bool(self._browser.is_connected())
            except Exception:
                connected = False
        return {
            "playwright_available": playwright_available(),
            "browser_connected": connected,
            "active_contexts": len(self._sessions),
            "max_contexts": self.max_browser_contexts,
            "max_browser_contexts": self.max_browser_contexts,
            "idle_ttl_s": self.idle_ttl_s,
            "max_screenshots": self.max_screenshots,
            "max_screenshot_bytes": self.max_screenshot_bytes,
            "console_limit": self.console_limit,
            "network_limit": self.network_limit,
        }

    # ------------------------------------------------------------------ browser
    async def _ensure_browser_locked(self) -> Any:
        if self._browser is not None:
            try:
                if self._browser.is_connected():
                    return self._browser
            except Exception:
                pass
        await self._shutdown_browser_locked()
        try:
            pw = await _start_playwright_scrubbed()
        except BrowserUnavailableError:
            raise
        except Exception as exc:
            message, _ = redact_secrets(f"{type(exc).__name__}: {exc}"[:500])
            raise BrowserUnavailableError(
                f"Failed to start Playwright ({message}). {_INSTALL_HINT}"
            ) from exc
        proc = _find_driver_proc(pw)
        job = attach_windows_process_job(proc.pid) if proc is not None else None
        self._playwright = pw
        self._driver_job = job
        try:
            args = [
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-proxy-server",
                "--no-first-run",
                "--no-default-browser-check",
                "--dns-prefetch-disable",
                "--disable-background-networking",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]
            if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
                args.append("--no-sandbox")
            browser = await pw.chromium.launch(
                headless=True,
                args=args,
                env=_scrubbed_browser_env(),
            )
        except BaseException as exc:
            await _await_cleanup(self._shutdown_browser_locked())
            text = str(exc).lower()
            if isinstance(exc, Exception) and (
                "executable doesn't exist" in text or "playwright install" in text
            ):
                raise BrowserUnavailableError(
                    "Chromium is not installed for Playwright. Run: "
                    "python -m playwright install chromium"
                ) from exc
            raise
        self._browser = browser
        return browser

    async def _shutdown_browser_locked(self) -> None:
        pw, job = self._playwright, self._driver_job
        self._browser = None
        self._playwright = None
        self._driver_job = None
        proc = _find_driver_proc(pw)
        descendants = (
            _list_descendant_pids(getattr(proc, "pid", None)) if proc is not None else []
        )

        async def _stop_all() -> None:
            try:
                # Playwright's browser.close() can stall for several seconds on Windows,
                # and pw.stop() blocks while Chromium is still open.  Give the driver a
                # very short graceful window, then terminate every recorded descendant
                # and the driver itself so no orphan Chromium survives.
                if job is not None:
                    try:
                        job.close()
                    except Exception:
                        pass
                if pw is not None:
                    try:
                        await asyncio.wait_for(pw.stop(), timeout=0.4)
                    except BaseException:
                        pass
                _force_kill_sync(proc, descendants)
                if proc is not None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=0.8)
                    except BaseException:
                        pass
                    try:
                        await asyncio.wait_for(kill_process_tree(proc, job=None), timeout=0.8)
                    except BaseException:
                        pass
                elif descendants:
                    _force_kill_sync(None, descendants)
            finally:
                # Second sweep: anything spawned while the driver was stopping.
                _force_kill_sync(proc, descendants)
                if proc is not None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=0.5)
                    except BaseException:
                        pass

        cancelled = await _await_cleanup(_stop_all())
        if cancelled:
            raise asyncio.CancelledError()

    async def _evict_locked(self, keep_key: str) -> None:
        while len(self._sessions) >= self.max_browser_contexts:
            candidates: list[tuple[float, str]] = []
            with self._state_lock:
                for key, session in self._sessions.items():
                    if key == keep_key:
                        continue
                    if int(self._busy_counts.get(key, 0)) > 0:
                        continue
                    key_lock = self._key_locks.get(key)
                    if key_lock is not None and key_lock.locked():
                        continue
                    candidates.append((session.last_used_at, key))
            if not candidates:
                break
            _, victim_key = min(candidates)
            victim = self._sessions.pop(victim_key, None)
            if victim is not None:
                cancelled = await _await_cleanup(victim.close())
                self._prune_key_lock(victim_key)
                if cancelled:
                    raise asyncio.CancelledError()

    async def _cleanup_session_locked(
        self, key: str, session: BrowserSession | None
    ) -> None:
        """Drop a cancelled/failed execution's session and stop an idle browser.

        Caller holds the per-key lock so no concurrent execute for ``key`` can
        observe the half-open session.  Context/browser cleanup is shielded and
        runs without holding the global lock across slow awaits.
        """
        global_lock = self._global_lock
        if global_lock is None:
            return
        async with global_lock:
            if session is not None:
                if self._sessions.get(key) is session:
                    self._sessions.pop(key, None)
            else:
                current = self._sessions.get(key)
                if current is not None and current.closed:
                    self._sessions.pop(key, None)
                    session = current
        if session is not None:
            await _await_cleanup(session.close())
        async with global_lock:
            if not self._sessions and (
                self._browser is not None or self._playwright is not None
            ):
                await _await_cleanup(self._shutdown_browser_locked())
        self._prune_key_lock(key)

    async def _create_session(self, key: str, ws: Path) -> BrowserSession:
        lock = self._global_lock
        assert lock is not None
        async with lock:
            existing = self._sessions.get(key)
            if existing is not None and not existing.closed and existing.workspace_root == ws:
                return existing
            if existing is not None:
                self._sessions.pop(key, None)
                cancelled = await _await_cleanup(existing.close())
                if cancelled:
                    raise asyncio.CancelledError()
            await self._evict_locked(keep_key=key)
            browser = await self._ensure_browser_locked()
            context = None
            try:
                context = await browser.new_context(
                    viewport={"width": 1440, "height": 900},
                    service_workers="block",
                    accept_downloads=False,
                    ignore_https_errors=True,
                )
                page = await context.new_page()
                session = BrowserSession(
                    key,
                    ws,
                    manager=self,
                    console_limit=self.console_limit,
                    network_limit=self.network_limit,
                    max_screenshots=self.max_screenshots,
                    max_screenshot_bytes=self.max_screenshot_bytes,
                )
                await session.attach(context, page)
            except BaseException:
                if context is not None:
                    async def _close_failed_context() -> None:
                        try:
                            await asyncio.wait_for(context.close(), timeout=5.0)
                        except BaseException:
                            pass

                    await _await_cleanup(_close_failed_context())
                raise
            self._sessions[key] = session
            self._ensure_reaper()
            return session

    # ------------------------------------------------------------------ reaper
    def _ensure_reaper(self) -> None:
        if self._reaper_task is None or self._reaper_task.done():
            self._reaper_task = asyncio.create_task(
                self._reaper_loop(), name="forge-browser-reaper"
            )

    async def _reaper_loop(self) -> None:
        interval = max(1.0, min(30.0, self.idle_ttl_s / 2.0))
        try:
            while True:
                await asyncio.sleep(interval)
                try:
                    await self.reap_idle()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    continue
        except asyncio.CancelledError:
            return

    async def reap_idle(self) -> int:
        """Close contexts idle for at least ``idle_ttl_s``; returns how many were reaped."""
        if self._loop is None:
            return 0
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return 0
        if loop is not self._loop:
            return 0
        lock = self._global_lock
        if lock is None:
            return 0
        now = time.monotonic()
        expired: list[tuple[str, BrowserSession]] = []
        async with lock:
            with self._state_lock:
                for key, session in list(self._sessions.items()):
                    if int(self._busy_counts.get(key, 0)) > 0:
                        continue
                    key_lock = self._key_locks.get(key)
                    if key_lock is not None and key_lock.locked():
                        continue
                    if now - session.last_used_at >= self.idle_ttl_s:
                        self._sessions.pop(key, None)
                        expired.append((key, session))
        pending_cancel: BaseException | None = None
        for key, session in expired:
            cancelled = await _await_cleanup(session.close())
            self._prune_key_lock(key)
            if cancelled and pending_cancel is None:
                pending_cancel = asyncio.CancelledError()
        try:
            async with lock:
                if not self._sessions and (
                    self._browser is not None or self._playwright is not None
                ):
                    cancelled = await _await_cleanup(self._shutdown_browser_locked())
                    if cancelled and pending_cancel is None:
                        pending_cancel = asyncio.CancelledError()
        except asyncio.CancelledError as exc:
            pending_cancel = pending_cancel or exc
        except BaseException:
            pass
        if pending_cancel is not None:
            raise pending_cancel
        return len(expired)

    # ------------------------------------------------------------------ public API
    async def execute(
        self,
        session_key: str,
        action: str,
        *,
        workspace_root: Path | str,
        url: str = "",
        selector: str = "",
        text: str = "",
        timeout_ms: Any = _DEFAULT_TIMEOUT_MS,
        full_page: bool = False,
    ) -> dict[str, Any]:
        self._ensure_loop()
        if not isinstance(action, str) or action not in ALLOWED_BROWSER_ACTIONS:
            raise BrowserPolicyError(
                f"Unsupported browser action: {str(action)[:50]!r}. "
                f"Allowed: {', '.join(ALLOWED_BROWSER_ACTIONS)}"
            )
        key = str(session_key or "default")
        if action == "open":
            validate_local_url(url)
        if action == "close":
            return await self._close_with_info(key)
        self._busy_enter(key)
        try:
            ws = Path(workspace_root).expanduser()
            try:
                ws = ws.resolve(strict=True)
            except OSError as exc:
                raise BrowserPolicyError(f"workspace_root is not accessible: {ws}") from exc
            if not ws.is_dir():
                raise BrowserPolicyError("workspace_root must be a directory")
            await self.reap_idle()
            lock = self._get_session_lock(key)
            session: BrowserSession | None = None
            async with lock:
                try:
                    session = self._sessions.get(key)
                    if session is not None and (
                        session.closed or session.workspace_root != ws
                    ):
                        global_lock = self._global_lock
                        if global_lock is not None:
                            async with global_lock:
                                self._sessions.pop(key, None)
                        try:
                            await session.close()
                        except BaseException:
                            pass
                        session = None
                    if session is None:
                        session = await self._create_session(key, ws)
                    result = await session.dispatch(
                        action,
                        url=url,
                        selector=selector,
                        text=text,
                        timeout_ms=timeout_ms,
                        full_page=full_page,
                    )
                    if session.closed:
                        # An origin escape resets the context/page during dispatch;
                        # drop the closed session and stop an idle browser now.
                        await self._cleanup_session_locked(key, session)
                    return result
                except BaseException:
                    # Includes asyncio.CancelledError (wait_for timeout / task.cancel):
                    # close the half-open context and reap the browser if it was the
                    # last active session, then re-raise unchanged.
                    await self._cleanup_session_locked(key, session)
                    raise
        finally:
            self._busy_exit(key)
            self._prune_key_lock(key)

    async def _close_with_info(self, key: str) -> dict[str, Any]:
        self._ensure_loop()
        self._busy_enter(key)
        total = 0
        blocked = 0
        closed = False
        cancelled = False
        try:
            lock = self._get_session_lock(key)
            async with lock:
                global_lock = self._global_lock
                session: BrowserSession | None = None
                if global_lock is not None:
                    async with global_lock:
                        session = self._sessions.pop(key, None)
                if session is not None:
                    total = session.secrets_redacted_total
                    blocked = session.blocked_requests
                    cancelled = await _await_cleanup(session.close()) or cancelled
                    closed = True
                if global_lock is not None:
                    async with global_lock:
                        if not self._sessions and (
                            self._browser is not None or self._playwright is not None
                        ):
                            cancelled = (
                                await _await_cleanup(self._shutdown_browser_locked()) or cancelled
                            )
        finally:
            self._busy_exit(key)
            self._prune_key_lock(key)
        if cancelled:
            raise asyncio.CancelledError()
        return {
            "ok": True,
            "action": "close",
            "closed": closed,
            "secrets_redacted": 0,
            "secrets_redacted_total": total,
            "blocked_requests": blocked,
        }

    async def close(self, session_key: str, *, workspace_root: Path | str | None = None) -> bool:
        """Close one session's context.  Idempotent; returns True when a session existed."""
        if self._loop is None:
            return False
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        if loop is not self._loop:
            self._abandon_previous_loop_sync()
            return False
        key = str(session_key or "default")
        self._busy_enter(key)
        session: BrowserSession | None = None
        cancelled = False
        try:
            lock = self._get_session_lock(key)
            async with lock:
                global_lock = self._global_lock
                if global_lock is not None:
                    async with global_lock:
                        session = self._sessions.pop(key, None)
                if session is not None:
                    cancelled = await _await_cleanup(session.close()) or cancelled
                if global_lock is not None:
                    async with global_lock:
                        if not self._sessions and (
                            self._browser is not None or self._playwright is not None
                        ):
                            cancelled = (
                                await _await_cleanup(self._shutdown_browser_locked()) or cancelled
                            )
        finally:
            self._busy_exit(key)
            self._prune_key_lock(key)
        if cancelled:
            raise asyncio.CancelledError()
        return session is not None

    async def close_all(self) -> None:
        """Close every context, browser and Playwright driver; safe to call repeatedly."""
        if self._loop is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if loop is not self._loop:
            self._abandon_previous_loop_sync()
            return
        reaper, self._reaper_task = self._reaper_task, None
        cancelled = False
        if reaper is not None and not reaper.done():
            reaper.cancel()
            try:
                await asyncio.gather(reaper, return_exceptions=True)
            except asyncio.CancelledError:
                cancelled = True
            except BaseException:
                pass
        lock = self._global_lock
        try:
            if lock is not None:
                async with lock:
                    sessions = list(self._sessions.values())
                    self._sessions.clear()
                    for session in sessions:
                        cancelled = (
                            await _await_cleanup(session.close()) or cancelled
                        )
                    with self._state_lock:
                        # All old sessions are closed now.  Keep locks that still
                        # have active/queued operations; their own finally blocks
                        # prune them once busy_count reaches zero.
                        for key in list(self._key_locks):
                            if int(self._busy_counts.get(key, 0)) == 0:
                                self._key_locks.pop(key, None)
                        self._busy_counts = {
                            key: count
                            for key, count in self._busy_counts.items()
                            if int(count) > 0
                        }
                    cancelled = (
                        await _await_cleanup(self._shutdown_browser_locked()) or cancelled
                    )
        except BaseException:
            pw, job = self._playwright, self._driver_job
            self._playwright = None
            self._browser = None
            self._driver_job = None
            if job is not None:
                try:
                    job.close()
                except Exception:
                    pass
            proc = _find_driver_proc(pw)
            if proc is not None:
                descendants = _list_descendant_pids(getattr(proc, "pid", None))
                _force_kill_sync(proc, descendants)
            raise
        if cancelled:
            raise asyncio.CancelledError()


_manager = BrowserSessionManager()


def get_browser_manager() -> BrowserSessionManager:
    """Return the process-wide browser session manager singleton."""
    return _manager


browser_manager = _manager

__all__ = [
    "ALLOWED_BROWSER_ACTIONS",
    "BrowserPolicyError",
    "BrowserSession",
    "BrowserSessionManager",
    "BrowserUnavailableError",
    "LOCAL_BROWSER_HOSTS",
    "browser_manager",
    "get_browser_manager",
    "is_allowed_local_url",
    "playwright_available",
    "validate_local_url",
]
