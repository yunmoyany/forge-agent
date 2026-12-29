"""Harbor <-> ForgeAgent external agent bridge.

Runs the production ForgeAgent AgentHarness loop on the Harbor host process and
executes all shell and filesystem tools inside the task container via
`BaseEnvironment.exec`, so Harbor's isolated image build, network policy and
official verifier run unmodified.

Usage (from Harbor CLI):
    PYTHONPATH=/path/to/forge-agent harbor run \
        -p /path/to/tasks \
        -a integrations.harbor_bridge.forge_harbor_agent:ForgeAgentHarborAgent
"""

from __future__ import annotations

import asyncio
import base64
import difflib
import inspect
import json
import os
import posixpath
import re
import shlex
import time
import uuid
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from forge_agent import __version__
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.factory import assemble_harness
from forge_agent.core.rules import match_posix_glob
from forge_agent.core.runtime_config import RuntimeLLMConfig, close_llm_clients
from forge_agent.sandbox.base import CommandResult
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import Tool, ToolExecutionResult

try:  # pragma: no cover - exercised inside Harbor runtime
    from harbor.agents.capabilities import AgentCapabilities
except ImportError:  # Harbor <0.32 or local unit tests without capabilities module.
    @dataclass(frozen=True)
    class AgentCapabilities:  # type: ignore[no-redef]
        skills: bool = False
        windows: bool = False
        mcp_servers: bool = False
        mcp_http_headers: bool = False

try:  # pragma: no cover - exercised inside Harbor runtime
    from harbor.agents.base import BaseAgent
except ImportError:  # Local unit tests on machines without Harbor installed.
    class BaseAgent:  # type: ignore[no-redef]
        capabilities = AgentCapabilities()

        def __init__(self, logs_dir: Path, model_name: str | None = None, **kwargs: Any) -> None:
            self.logs_dir = Path(logs_dir)
            self.model_name = model_name
            self._extra_env: dict[str, str] = dict(kwargs.get("extra_env") or {})

        @staticmethod
        def name() -> str:
            return "forge-agent"

        def version(self) -> str | None:
            return f"{__version__}-harbor"


_SKIP_DIRS = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache"}
)
_MAX_TEXT_BYTES = 5 * 1024 * 1024  # 5 MB cap matching built-in file tools
# Keep every single `environment.exec(command=...)` well below Linux MAX_ARG_STRLEN (128 KB).
_MAX_INLINE_BYTES = 45_000  # divisible by 3 -> 60,000 base64 chars (~60.8 KB wrapped)
_PRINTF_CHUNK_BYTES = 12_000  # <= 48 KB worst-case octal escaped

_CAPS_PROBE_CMD = (
    'PY=""\n'
    "for p in python3 python; do\n"
    '  if command -v "$p" >/dev/null 2>&1 && '
    "\"$p\" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then\n"
    '    PY="$p"\n'
    "    break\n"
    "  fi\n"
    "done\n"
    'B64=""\n'
    "if command -v base64 >/dev/null 2>&1; then\n"
    '  B64="base64"\n'
    "elif command -v openssl >/dev/null 2>&1; then\n"
    '  B64="openssl"\n'
    "fi\n"
    "printf '__FORGE_CAPS__:%s:%s\\n' \"${PY:-NONE}\" \"${B64:-NONE}\""
)

_FIND_PRUNE_EXPR = (
    r"\( -name .git -o -name node_modules -o -name __pycache__ "
    r"-o -name .venv -o -name venv -o -name .tox -o -name .mypy_cache -o -name .pytest_cache \) -prune -o"
)

# Self-contained Python 3.6+ program executed via stdin heredoc inside containers that have Python.
# Receives `_FORGE_PAYLOAD` directly in the stdin script (never via CLI argv) and emits a single
# delimited JSON record over stdout so arbitrary file contents / stderr never corrupt framing.
_CONTAINER_PY = r'''
import difflib, json, os, re, sys
from pathlib import Path

payload = _FORGE_PAYLOAD
op = payload["op"]
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache"}
MAX_TEXT_BYTES = 5 * 1024 * 1024

def out(text, is_error=False):
    print("__FORGE_JSON__" + json.dumps({"output": str(text), "is_error": bool(is_error)}, ensure_ascii=False))

def resolve(p):
    p = os.path.expanduser(str(p or "."))
    return Path(p) if os.path.isabs(p) else (Path.cwd() / p)

def rel_posix(fp, base):
    if fp == base:
        return fp.name
    try:
        return fp.relative_to(base).as_posix()
    except ValueError:
        return fp.as_posix()

def compile_glob(pat):
    i, n = 0, len(pat)
    parts = ["^"]
    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                while i + 1 < n and pat[i + 1] == "*":
                    i += 1
                if i + 1 < n and pat[i + 1] == "/":
                    parts.append("(?:.+/)?")
                    i += 2
                    continue
                parts.append(".*")
                i += 1
                continue
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pat[j] in ("!", "^"):
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                parts.append(re.escape("["))
                i += 1
            else:
                inner = pat[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                parts.append("[" + inner.replace("\\", "\\\\") + "]")
                i = j + 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))

def match_glob(rel, pat):
    norm_r = rel.replace("\\", "/").lstrip("/")
    while norm_r.startswith("./"):
        norm_r = norm_r[2:]
    norm_p = pat.replace("\\", "/").strip().lstrip("/")
    while norm_p.startswith("./"):
        norm_p = norm_p[2:]
    if not norm_r or not norm_p:
        return False
    rx = compile_glob(norm_p)
    if rx.match(norm_r) is not None:
        return True
    if "/" not in norm_p:
        if rx.match(norm_r.rsplit("/", 1)[-1]) is not None:
            return True
    return False

def read_text_safe(target, display_path):
    st = target.stat()
    if st.st_size > MAX_TEXT_BYTES:
        return None, f"Error: '{display_path}' is too large ({st.st_size} bytes > 5 MB limit)."
    raw = target.read_bytes()
    if b"\x00" in raw[:8192]:
        return None, f"Error: '{display_path}' appears to be a binary file ({len(raw)} bytes) and cannot be read as UTF-8 text."
    return raw.decode("utf-8", errors="replace"), None

def fast_post_edit_diag(target, content, display_path):
    if not payload.get("post_edit_diagnostics"):
        return ""
    ext = target.suffix.lower()
    if ext == ".py":
        import ast
        try:
            ast.parse(content, filename=str(display_path))
        except SyntaxError as exc:
            ln = exc.lineno or 1
            col = exc.offset or 1
            return f"\n\n[Post-Edit Diagnostics: 1 error(s) detected in '{display_path}']\n- [syntax] line {ln}:{col}: {exc.msg}"
    elif ext == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            return f"\n\n[Post-Edit Diagnostics: 1 error(s) detected in '{display_path}']\n- [json] line {exc.lineno}:{exc.colno}: {exc.msg}"
    return ""

try:
    if op == "read_file":
        target = resolve(payload["path"])
        if not target.exists():
            out(f"Error: path not found: {payload['path']}", True)
        elif target.is_dir():
            entries = sorted(target.iterdir(), key=lambda x: (not x.is_dir(), x.name))[:400]
            lines = [f"{e.name}/" if e.is_dir() else e.name for e in entries]
            out(f"Directory: {target} ({len(entries)} entries, cwd={Path.cwd()})\n" + ("\n".join(lines) if lines else "(empty)"))
        else:
            text, err = read_text_safe(target, payload["path"])
            if err:
                out(err, True)
            else:
                lines = text.splitlines()
                if not lines:
                    out(f"{target} (empty file, 0 lines)")
                else:
                    start = max(1, int(payload.get("start_line") or 1))
                    if start > len(lines):
                        out(f"{target} has only {len(lines)} lines (requested start_line={start}).")
                    else:
                        end = int(payload["end_line"]) if payload.get("end_line") is not None else start + 499
                        end = max(start, min(end, start + 999, len(lines)))
                        body = "\n".join(f"{i:>5}| {lines[i-1]}" for i in range(start, end + 1))
                        out(f"{target} (showing {start}-{end} of {len(lines)} lines)\n{body}")
    elif op == "write_file":
        target = resolve(payload["path"])
        content = str(payload["content"])
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        diag = fast_post_edit_diag(target, content, payload["path"])
        out(f"Wrote {len(content.encode('utf-8'))} bytes ({len(content.splitlines())} lines) to {target}{diag}")
    elif op == "edit_file":
        target = resolve(payload["path"])
        if not target.is_file():
            out(f"Error: file not found: {payload['path']}", True)
        else:
            text, err = read_text_safe(target, payload["path"])
            if err:
                out(err, True)
            else:
                old = str(payload["old_text"])
                new = str(payload["new_text"])
                if not old:
                    out("Error: 'old_text' must not be empty", True)
                else:
                    cnt = text.count(old)
                    if cnt == 0 and "\r\n" in text and "\r\n" not in old and "\n" in old:
                        old_crlf = old.replace("\n", "\r\n")
                        cnt = text.count(old_crlf)
                        if cnt > 0:
                            old = old_crlf
                            new = new.replace("\r\n", "\n").replace("\n", "\r\n")
                    if cnt == 0:
                        out(f"Error: old_text not found in {payload['path']}", True)
                    elif cnt > 1 and not payload.get("replace_all"):
                        out(f"Error: old_text occurs {cnt} times; include more surrounding context or set replace_all=true", True)
                    else:
                        updated = text.replace(old, new) if payload.get("replace_all") else text.replace(old, new, 1)
                        with target.open("w", encoding="utf-8", newline="") as fh:
                            fh.write(updated)
                        diff = "".join(difflib.unified_diff(text.splitlines(True), updated.splitlines(True), fromfile="a/" + str(payload["path"]), tofile="b/" + str(payload["path"])))[:12000]
                        diag = fast_post_edit_diag(target, updated, payload["path"])
                        out(f"Updated {target}\n{diff}{diag}")
    elif op == "multi_edit":
        target = resolve(payload["path"])
        edits = payload.get("edits")
        if not target.is_file():
            out(f"Error: file not found: {payload['path']}", True)
        elif not isinstance(edits, list) or not edits:
            out("Error: non-empty 'edits' array is required", True)
        else:
            orig, err = read_text_safe(target, payload["path"])
            if err:
                out(err, True)
            else:
                cur = orig
                edit_err = ""
                for i, ed in enumerate(edits):
                    if not isinstance(ed, dict):
                        edit_err = f"edit #{i+1}: invalid edit entry"
                        break
                    old, new = str(ed.get("old_text", "")), str(ed.get("new_text", ""))
                    cnt = cur.count(old)
                    if old and cnt == 0 and "\r\n" in cur and "\r\n" not in old and "\n" in old:
                        old_crlf = old.replace("\n", "\r\n")
                        cnt = cur.count(old_crlf)
                        if cnt > 0:
                            old = old_crlf
                            new = new.replace("\r\n", "\n").replace("\n", "\r\n")
                    if not old or cnt == 0:
                        edit_err = f"edit #{i+1}: old_text not found (or empty)"
                        break
                    if cnt > 1:
                        edit_err = f"edit #{i+1}: old_text not unique ({cnt} matches)"
                        break
                    cur = cur.replace(old, new, 1)
                if edit_err:
                    out(f"Error: {edit_err}; file unchanged", True)
                else:
                    with target.open("w", encoding="utf-8", newline="") as fh:
                        fh.write(cur)
                    diff = "".join(difflib.unified_diff(orig.splitlines(True), cur.splitlines(True), fromfile="a/" + str(payload["path"]), tofile="b/" + str(payload["path"])))[:12000]
                    diag = fast_post_edit_diag(target, cur, payload["path"])
                    out(f"Applied {len(edits)} edits to {target}\n{diff}{diag}")
    elif op == "grep_search":
        base = resolve(payload.get("path") or ".")
        if not base.exists():
            out(f"Error: path not found: {payload.get('path')}", True)
        else:
            pattern = str(payload["pattern"])
            flags = re.I if payload.get("case_insensitive") else 0
            if payload.get("fixed_strings"):
                rx = re.compile(re.escape(pattern), flags)
            else:
                try:
                    rx = re.compile(pattern, flags)
                except re.error:
                    rx = re.compile(re.escape(pattern), flags)
            gpat = str(payload.get("glob") or "").strip()
            max_res = min(500, max(1, int(payload.get("max_results") or 100)))
            files_only = bool(payload.get("files_only"))
            ctx_lines = max(0, min(5, int(payload.get("context_lines") or 0)))
            if base.is_file():
                candidates = [base]
            else:
                candidates = []
                for root, dirs, files in os.walk(base):
                    dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                    for fname in sorted(files):
                        candidates.append(Path(root) / fname)
            hits, matched_files = [], set()
            for fp in candidates:
                rel = rel_posix(fp, base)
                if gpat and not match_glob(rel, gpat):
                    continue
                try:
                    if fp.stat().st_size > 2 * 1024 * 1024:
                        continue
                    raw = fp.read_bytes()
                    if b"\x00" in raw[:4096]:
                        continue
                    lines = raw.decode("utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines):
                    if rx.search(line):
                        matched_files.add(rel)
                        if not files_only and len(hits) < max_res:
                            if ctx_lines:
                                for j in range(max(0, idx - ctx_lines), min(len(lines), idx + ctx_lines + 1)):
                                    hits.append(f"{rel}:{j+1}:{lines[j][:240]}")
                            else:
                                hits.append(f"{rel}:{idx+1}:{line[:240]}")
            total = len(matched_files)
            if files_only:
                out(f"Matched {total} files\n" + "\n".join(sorted(matched_files)[:max_res]))
            else:
                out("\n".join(hits) if hits else f"No matches for {pattern!r}")
    elif op == "glob_files":
        base = resolve(payload.get("path") or ".")
        if not base.exists():
            out(f"Error: path not found: {payload.get('path')}", True)
        else:
            pat = str(payload["pattern"])
            max_res = min(1000, max(1, int(payload.get("max_results") or 200)))
            matches = []
            if base.is_file():
                if match_glob(base.name, pat):
                    matches.append(str(base))
            else:
                for root, dirs, files in os.walk(base):
                    dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                    for fname in sorted(files):
                        fp = Path(root) / fname
                        rel = rel_posix(fp, base)
                        if match_glob(rel, pat):
                            matches.append(str(fp))
                            if len(matches) >= max_res:
                                break
                    if len(matches) >= max_res:
                        break
            out("\n".join(matches) if matches else f"No files matched pattern '{pat}'")
    else:
        out(f"Unknown op: {op}", True)
except Exception as exc:
    out(f"{type(exc).__name__}: {exc}", True)
'''


@dataclass(slots=True)
class _ContainerCaps:
    python_bin: str  # "python3", "python", or ""
    b64_tool: str  # "base64", "openssl", or ""


_ENV_CAPS_CACHE: weakref.WeakKeyDictionary[Any, _ContainerCaps] = weakref.WeakKeyDictionary()


def _parse_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in {"1", "true", "yes", "y", "on"}:
        return True
    if s in {"0", "false", "no", "n", "off", ""}:
        return False
    return default


def _supports_kwarg(fn: Any, name: str) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _resolve_dotenv_path(explicit: str = "") -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    env_path = os.environ.get("FORGE_DOTENV_PATH", "").strip()
    if env_path:
        return env_path
    repo_env = Path(__file__).resolve().parents[2] / ".env"
    if repo_env.is_file():
        return str(repo_env)
    return "/root/forge-agent/.env"


def _summarize_traces_usage(traces: list[dict[str, Any]]) -> dict[str, Any]:
    """Recover exact LLM usage/cost/step counts from persisted traces (e.g. on cancellation)."""
    prompt = 0
    completion = 0
    cached = 0
    cache_prompt = 0
    cost = 0.0
    steps = 0
    for t in traces:
        if t.get("kind") == "llm":
            pt = int(t.get("prompt_tokens") or 0)
            ct = int(t.get("completion_tokens") or 0)
            md = t.get("metadata") or {}
            ca = int(md.get("cached_tokens") or 0)
            prompt += pt
            completion += ct
            if md.get("cache_hit_rate") is not None or md.get("cache_reported") or ca > 0:
                cached += ca
                cache_prompt += pt
            cost = round(cost + float(md.get("cost_usd") or 0.0), 6)
            steps = max(steps, int(t.get("step") or 0))
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
        "cached_tokens": cached,
        "cache_prompt_tokens": cache_prompt,
        "estimated_cost_usd": cost,
        "steps": steps,
    }


class HarborExecSandbox:
    """SandboxBackend proxy that runs commands inside the Harbor task environment."""

    mode = "docker"
    remote_filesystem: bool = True

    def __init__(self, environment: Any, workspace_root: Path | None = None) -> None:
        self.environment = environment
        self.workspace_root = workspace_root or Path("/app")
        self._caps: _ContainerCaps | None = None

    async def run_command(
        self,
        command: str,
        timeout: int = 30,
        on_output: Any = None,
    ) -> CommandResult:
        start = time.perf_counter()
        tsec = max(1, int(timeout))
        try:
            res = await asyncio.wait_for(
                self.environment.exec(command=command, timeout_sec=tsec),
                timeout=tsec + 10,
            )
            ms = int((time.perf_counter() - start) * 1000)
            raw_rc = getattr(res, "return_code", 1)
            rc = 1 if raw_rc is None else int(raw_rc)
            stdout = getattr(res, "stdout", None) or ""
            stderr = getattr(res, "stderr", None) or ""
            err_low = stderr.lower()
            timed_out = (
                rc == 124
                or (rc != 0 and ("timed out" in err_low or "timeout" in err_low))
                or (rc in (1, 137, 143) and ms >= tsec * 980 and not stdout.strip())
            )
            if timed_out:
                rc = 124
                if not stderr.strip():
                    stderr = f"[command timed out after {tsec}s]"
            return CommandResult(
                exit_code=rc,
                stdout=stdout,
                stderr=stderr,
                timed_out=timed_out,
                duration_ms=ms,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            ms = int((time.perf_counter() - start) * 1000)
            is_to = (
                isinstance(exc, (asyncio.TimeoutError, TimeoutError))
                or "timeout" in type(exc).__name__.lower()
                or "timed out" in str(exc).lower()
            )
            stderr = f"{type(exc).__name__}: {exc}"
            if is_to and not str(exc).strip():
                stderr = f"{type(exc).__name__}: [command timed out after {tsec}s]"
            return CommandResult(
                exit_code=124 if is_to else 1,
                stdout="",
                stderr=stderr,
                timed_out=is_to,
                duration_ms=ms,
            )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_wrapped(data: bytes, width: int = 76) -> str:
    raw = _b64(data)
    if not raw:
        return ""
    return "\n".join(raw[i : i + width] for i in range(0, len(raw), width))


def _posix_path_expr(raw_path: str) -> str:
    """Safely quote a POSIX container path, preserving leading `~` / `~/` expansion."""
    p = str(raw_path or ".")
    if p == "~":
        return '"$HOME"'
    if p.startswith("~/"):
        return '"$HOME"/' + shlex.quote(p[2:])
    return shlex.quote(p)


def _printf_escape_bytes(chunk: bytes) -> str:
    """Encode arbitrary bytes into a single-quoted POSIX `printf --` format string."""
    parts: list[str] = []
    for b in chunk:
        if b == 37:  # '%'
            parts.append("%%")
        elif b == 92:  # '\\'
            parts.append("\\\\")
        elif b == 39 or b < 32 or b >= 127:  # single-quote, control, non-ASCII
            parts.append(f"\\{b:03o}")
        else:
            parts.append(chr(b))
    return "".join(parts)


def _py_command(code: str, payload: dict[str, Any], *, python_bin: str = "") -> str:
    """Single-invocation stdin-heredoc Python command (no CLI argv payload, no `|| python` double-exec)."""
    payload_b64 = _b64_wrapped(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    heredoc_body = (
        "import base64, json\n"
        '_FORGE_PAYLOAD = json.loads(base64.b64decode("""\n'
        + payload_b64
        + '\n""").decode("utf-8"))\n'
        + code.lstrip("\n")
    )
    if python_bin and re.fullmatch(r"[A-Za-z0-9_./-]+", python_bin):
        py_select = f"PY={shlex.quote(python_bin)}\n"
    else:
        py_select = (
            'PY=""\n'
            "for p in python3 python; do\n"
            '  if command -v "$p" >/dev/null 2>&1 && '
            "\"$p\" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then\n"
            '    PY="$p"\n'
            "    break\n"
            "  fi\n"
            "done\n"
        )
    return (
        py_select
        + 'if [ -z "$PY" ]; then printf \'__FORGE_NO_PY__\\n\'; exit 127; fi\n'
        '"$PY" - <<\'__FORGE_EOF__\'\n'
        + heredoc_body.rstrip("\n")
        + "\n__FORGE_EOF__\n"
    )


def _get_cached_caps(sandbox: HarborExecSandbox) -> _ContainerCaps | None:
    if sandbox._caps is not None:
        return sandbox._caps
    try:
        return _ENV_CAPS_CACHE.get(sandbox.environment)
    except TypeError:
        return None


def _set_cached_caps(sandbox: HarborExecSandbox, caps: _ContainerCaps) -> None:
    sandbox._caps = caps
    try:
        _ENV_CAPS_CACHE[sandbox.environment] = caps
    except TypeError:
        pass


async def _detect_container_caps(sandbox: HarborExecSandbox) -> _ContainerCaps:
    cached = _get_cached_caps(sandbox)
    if cached is not None:
        return cached
    res = await sandbox.run_command(_CAPS_PROBE_CMD, timeout=15)
    py_bin = ""
    b64_tool = "base64"
    marker = "__FORGE_CAPS__:"
    idx = res.stdout.rfind(marker)
    if idx >= 0:
        line = res.stdout[idx + len(marker) :].strip().splitlines()[0]
        parts = line.split(":", 1)
        raw_py = parts[0].strip() if parts else "NONE"
        raw_b64 = parts[1].strip() if len(parts) > 1 else "NONE"
        py_bin = "" if raw_py in {"", "NONE"} else raw_py
        b64_tool = "" if raw_b64 in {"", "NONE"} else raw_b64
    caps = _ContainerCaps(python_bin=py_bin, b64_tool=b64_tool)
    _set_cached_caps(sandbox, caps)
    return caps


def _posix_decode_fn(caps: _ContainerCaps) -> str:
    if caps.b64_tool == "base64":
        return "base64 -d"
    if caps.b64_tool == "openssl":
        return "openssl base64 -d"
    return (
        "(if command -v base64 >/dev/null 2>&1; then base64 -d; "
        "elif command -v openssl >/dev/null 2>&1; then openssl base64 -d; "
        "else _P=$(command -v python3 || command -v python || true); "
        'if [ -n "$_P" ]; then "$_P" -c \'import base64,sys;sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))\'; '
        'else echo "Error: no base64 decoder available" >&2; exit 127; fi; fi)'
    )


def _display_posix_path(raw_path: str, cwd: str) -> str:
    p = str(raw_path or ".")
    if p.startswith("/") or not cwd:
        return p
    norm_cwd = cwd.replace("\\", "/").rstrip("/")
    return posixpath.normpath(f"{norm_cwd}/{p}")


def _strip_base_prefix(raw_entry: str, base_arg: str) -> str:
    entry = raw_entry.replace("\\", "/")
    base = str(base_arg or ".").replace("\\", "/").strip()
    if base in {"", "."}:
        while entry.startswith("./"):
            entry = entry[2:]
        return entry
    base_clean = base.rstrip("/")
    if entry == base_clean:
        return posixpath.basename(entry)
    prefix = base_clean + "/"
    if entry.startswith(prefix):
        return entry[len(prefix) :]
    while entry.startswith("./"):
        entry = entry[2:]
    return entry


async def _posix_write_bytes(
    sandbox: HarborExecSandbox,
    caps: _ContainerCaps,
    raw_path: str,
    raw_bytes: bytes,
    *,
    timeout: int = 60,
) -> tuple[bool, str]:
    path_expr = _posix_path_expr(raw_path)
    if not raw_bytes:
        cmd = (
            "set -e\n"
            f"_T={path_expr}\n"
            '_D=$(dirname -- "$_T")\n'
            'mkdir -p -- "$_D"\n'
            ': > "$_T"'
        )
        res = await sandbox.run_command(cmd, timeout=timeout)
        if res.exit_code != 0:
            err = res.stderr.strip() or res.stdout.strip() or f"write failed (exit={res.exit_code})"
            return False, err[:1500]
        return True, ""

    use_printf = not caps.b64_tool and not caps.python_bin
    chunk_size = _PRINTF_CHUNK_BYTES if use_printf else _MAX_INLINE_BYTES
    chunks = [raw_bytes[i : i + chunk_size] for i in range(0, len(raw_bytes), chunk_size)]
    multi = len(chunks) > 1
    uid = uuid.uuid4().hex[:10]
    decode_cmd = _posix_decode_fn(caps)

    for idx, chunk in enumerate(chunks):
        redir = ">" if idx == 0 else ">>"
        dest_var = f'"${{_T}}.forge_tmp_{uid}"' if multi else '"$_T"'
        lines = ["set -e", f"_T={path_expr}"]
        if idx == 0:
            lines.append('_D=$(dirname -- "$_T")')
            lines.append('mkdir -p -- "$_D"')
        if use_printf:
            escaped = _printf_escape_bytes(chunk)
            lines.append(f"printf -- '{escaped}' {redir} {dest_var}")
        else:
            b64_body = _b64_wrapped(chunk)
            lines.append(f"{decode_cmd} {redir} {dest_var} <<'__FORGE_B64__'")
            lines.append(b64_body)
            lines.append("__FORGE_B64__")
        if multi and idx == len(chunks) - 1:
            lines.append(f'mv -f -- "${{_T}}.forge_tmp_{uid}" "$_T"')

        res = await sandbox.run_command("\n".join(lines) + "\n", timeout=timeout)
        if res.exit_code != 0:
            if multi:
                await sandbox.run_command(
                    f'_T={path_expr}; rm -f -- "${{_T}}.forge_tmp_{uid}"', timeout=10
                )
            err = res.stderr.strip() or res.stdout.strip() or f"write failed (exit={res.exit_code})"
            return False, err[:1500]
    return True, ""


async def _posix_read_target(
    sandbox: HarborExecSandbox,
    raw_path: str,
    *,
    timeout: int = 30,
) -> tuple[str, Any, str]:
    """Read file/dir metadata & bytes from container without requiring Python.

    Returns `(kind, payload, cwd)` where `kind` is one of:
    `"file"`, `"dir"`, `"not_found"`, `"error"`.
    """
    path_expr = _posix_path_expr(raw_path)
    cmd = (
        f"_T={path_expr}\n"
        "_CWD=$(pwd)\n"
        'if [ ! -e "$_T" ]; then\n'
        "  printf '__FORGE_RF__:NOT_FOUND\\n'\n"
        'elif [ -d "$_T" ]; then\n'
        "  printf '__FORGE_RF__:DIR:%s\\n' \"$_CWD\"\n"
        "  _c=0\n"
        '  for _e in "$_T"/* "$_T"/.[!.]* "$_T"/..?*; do\n'
        '    [ -e "$_e" ] || [ -L "$_e" ] || continue\n'
        '    _n=${_e##*/}\n'
        '    if [ -d "$_e" ]; then printf \'D:%s\\n\' "$_n"; else printf \'F:%s\\n\' "$_n"; fi\n'
        "    _c=$((_c + 1))\n"
        '    [ "$_c" -ge 2000 ] && break\n'
        "  done\n"
        "  printf '__FORGE_RF_END__\\n'\n"
        'elif [ ! -f "$_T" ]; then\n'
        "  printf '__FORGE_RF__:NOT_FILE\\n'\n"
        "else\n"
        '  _SZ=$(wc -c < "$_T" | tr -d \' \\t\\r\\n\')\n'
        f'  if [ "$_SZ" -gt {_MAX_TEXT_BYTES} ]; then\n'
        "    printf '__FORGE_RF__:TOO_LARGE:%s\\n' \"$_SZ\"\n"
        "  elif command -v base64 >/dev/null 2>&1; then\n"
        "    printf '__FORGE_RF__:B64:%s\\n' \"$_CWD\"\n"
        '    base64 < "$_T"\n'
        "    printf '\\n__FORGE_RF_END__\\n'\n"
        "  elif command -v openssl >/dev/null 2>&1; then\n"
        "    printf '__FORGE_RF__:B64:%s\\n' \"$_CWD\"\n"
        '    openssl base64 -e < "$_T"\n'
        "    printf '\\n__FORGE_RF_END__\\n'\n"
        "  else\n"
        "    printf '__FORGE_RF__:RAW:%s\\n' \"$_CWD\"\n"
        '    cat -- "$_T"\n'
        "    printf '\\n__FORGE_RF_END__\\n'\n"
        "  fi\n"
        "fi"
    )
    res = await sandbox.run_command(cmd, timeout=timeout)
    if res.exit_code != 0 and "__FORGE_RF__:" not in res.stdout:
        err = res.stderr.strip() or res.stdout.strip() or f"container exec failed (exit={res.exit_code})"
        return "error", f"Error: {err[:1500]}", ""

    marker = "__FORGE_RF__:"
    idx = res.stdout.find(marker)
    if idx < 0:
        err = res.stderr.strip() or res.stdout.strip() or "unexpected empty response from container"
        return "error", f"Error: {err[:1500]}", ""

    rest = res.stdout[idx + len(marker) :]
    first_nl = rest.find("\n")
    header = rest if first_nl < 0 else rest[:first_nl]
    body_after = "" if first_nl < 0 else rest[first_nl + 1 :]
    end_marker = "__FORGE_RF_END__"
    end_idx = body_after.rfind(end_marker)
    body = body_after if end_idx < 0 else body_after[:end_idx]

    if header == "NOT_FOUND":
        return "not_found", f"Error: path not found: {raw_path}", ""
    if header == "NOT_FILE":
        return "error", f"Error: not a regular file: {raw_path}", ""
    if header.startswith("TOO_LARGE:"):
        sz = header.split(":", 1)[1].strip()
        return "error", f"Error: '{raw_path}' is too large ({sz} bytes > 5 MB limit).", ""
    if header.startswith("DIR:"):
        cwd = header.split(":", 1)[1].strip()
        entries: list[tuple[bool, str]] = []
        for ln in body.splitlines():
            if ln.startswith("D:"):
                entries.append((True, ln[2:]))
            elif ln.startswith("F:"):
                entries.append((False, ln[2:]))
        entries.sort(key=lambda item: (not item[0], item[1]))
        return "dir", entries[:400], cwd
    if header.startswith("B64:"):
        cwd = header.split(":", 1)[1].strip()
        compact = "".join(body.split())
        try:
            raw_bytes = base64.b64decode(compact) if compact else b""
        except Exception as exc:
            return "error", f"Error: failed to decode file content: {exc}", cwd
        return "file", raw_bytes, cwd
    if header.startswith("RAW:"):
        cwd = header.split(":", 1)[1].strip()
        if body.endswith("\n"):
            body = body[:-1]
        return "file", body.encode("utf-8", errors="replace"), cwd
    return "error", f"Error: unrecognized container read header: {header[:200]}", ""


async def _posix_read_file(
    sandbox: HarborExecSandbox,
    args: dict[str, Any],
    *,
    timeout: int = 30,
) -> ToolExecutionResult:
    raw_path = str(args.get("path", ""))
    kind, payload, cwd = await _posix_read_target(sandbox, raw_path, timeout=timeout)
    if kind in {"not_found", "error"}:
        return ToolExecutionResult(output=str(payload), is_error=True)
    display = _display_posix_path(raw_path, cwd)
    if kind == "dir":
        entries: list[tuple[bool, str]] = payload
        lines = [f"{name}/" if is_dir else name for is_dir, name in entries]
        return ToolExecutionResult(
            output=(
                f"Directory: {display} ({len(entries)} entries, cwd={cwd})\n"
                + ("\n".join(lines) if lines else "(empty)")
            )
        )

    raw_bytes: bytes = payload
    if b"\x00" in raw_bytes[:8192]:
        return ToolExecutionResult(
            output=(
                f"Error: '{raw_path}' appears to be a binary file ({len(raw_bytes)} bytes) "
                "and cannot be read as UTF-8 text."
            ),
            is_error=True,
        )
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not lines:
        return ToolExecutionResult(output=f"{display} (empty file, 0 lines)")
    start = max(1, int(args.get("start_line") or 1))
    if start > len(lines):
        return ToolExecutionResult(
            output=f"{display} has only {len(lines)} lines (requested start_line={start})."
        )
    end = int(args["end_line"]) if args.get("end_line") is not None else start + 499
    end = max(start, min(end, start + 999, len(lines)))
    body = "\n".join(f"{i:>5}| {lines[i - 1]}" for i in range(start, end + 1))
    return ToolExecutionResult(
        output=f"{display} (showing {start}-{end} of {len(lines)} lines)\n{body}"
    )


def _host_post_edit_diag(raw_path: str, content: str) -> str:
    """Host-side syntax check for POSIX fallback writes/edits when container Python is absent or payload is large."""
    import ast

    low = (raw_path or "").lower()
    detail = ""
    if low.endswith(".py"):
        try:
            ast.parse(content or "")
        except SyntaxError as exc:
            detail = f"L{exc.lineno}: {exc.msg or 'SyntaxError'}"
        except ValueError as exc:
            detail = f"ValueError: {exc}"
    elif low.endswith(".json"):
        try:
            json.loads(content or "")
        except json.JSONDecodeError as exc:
            detail = f"L{exc.lineno}:C{exc.colno}: {exc.msg}"
    if not detail:
        return ""
    return f"[Post-Edit Diagnostics: 1 error(s) detected in '{raw_path}']\n- {detail[:220]}"


async def _posix_write_file(
    sandbox: HarborExecSandbox,
    caps: _ContainerCaps,
    args: dict[str, Any],
    *,
    timeout: int = 60,
    post_edit_diagnostics: bool = False,
) -> ToolExecutionResult:
    raw_path = str(args.get("path", "")).strip()
    if not raw_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)
    content = str(args.get("content", ""))
    raw_bytes = content.encode("utf-8")
    ok, err = await _posix_write_bytes(sandbox, caps, raw_path, raw_bytes, timeout=timeout)
    if not ok:
        return ToolExecutionResult(output=f"Error: {err}", is_error=True)
    out_text = f"Wrote {len(raw_bytes)} bytes ({len(content.splitlines())} lines) to {raw_path}"
    if post_edit_diagnostics:
        diag = _host_post_edit_diag(raw_path, content)
        if diag:
            out_text += "\n" + diag
    return ToolExecutionResult(output=out_text)


async def _posix_edit_file(
    sandbox: HarborExecSandbox,
    caps: _ContainerCaps,
    args: dict[str, Any],
    *,
    timeout: int = 60,
    post_edit_diagnostics: bool = False,
) -> ToolExecutionResult:
    raw_path = str(args.get("path", "")).strip()
    old = str(args.get("old_text", ""))
    new = str(args.get("new_text", ""))
    replace_all = bool(args.get("replace_all", False))
    if not raw_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)
    if not old:
        return ToolExecutionResult(output="Error: 'old_text' must not be empty", is_error=True)

    kind, payload, cwd = await _posix_read_target(sandbox, raw_path, timeout=timeout)
    if kind == "not_found" or kind == "dir":
        return ToolExecutionResult(output=f"Error: file not found: {raw_path}", is_error=True)
    if kind != "file":
        return ToolExecutionResult(output=str(payload), is_error=True)

    raw_bytes: bytes = payload
    if b"\x00" in raw_bytes[:8192]:
        return ToolExecutionResult(
            output=f"Error: '{raw_path}' appears to be a binary file and cannot be edited as UTF-8 text.",
            is_error=True,
        )
    text = raw_bytes.decode("utf-8", errors="replace")
    cnt = text.count(old)
    if cnt == 0 and "\r\n" in text and "\r\n" not in old and "\n" in old:
        old_crlf = old.replace("\n", "\r\n")
        cnt = text.count(old_crlf)
        if cnt > 0:
            old = old_crlf
            new = new.replace("\r\n", "\n").replace("\n", "\r\n")
    if cnt == 0:
        return ToolExecutionResult(output=f"Error: old_text not found in {raw_path}", is_error=True)
    if cnt > 1 and not replace_all:
        return ToolExecutionResult(
            output=(
                f"Error: old_text occurs {cnt} times; include more surrounding context "
                "or set replace_all=true"
            ),
            is_error=True,
        )
    updated = text.replace(old, new) if replace_all else text.replace(old, new, 1)
    ok, err = await _posix_write_bytes(
        sandbox, caps, raw_path, updated.encode("utf-8"), timeout=timeout
    )
    if not ok:
        return ToolExecutionResult(output=f"Error: {err}", is_error=True)
    diff = "".join(
        difflib.unified_diff(
            text.splitlines(True),
            updated.splitlines(True),
            fromfile="a/" + raw_path,
            tofile="b/" + raw_path,
        )
    )[:12000]
    display = _display_posix_path(raw_path, cwd)
    out_text = f"Updated {display}\n{diff}"
    if post_edit_diagnostics:
        diag = _host_post_edit_diag(raw_path, updated)
        if diag:
            out_text += "\n" + diag
    return ToolExecutionResult(output=out_text)


async def _posix_multi_edit(
    sandbox: HarborExecSandbox,
    caps: _ContainerCaps,
    args: dict[str, Any],
    *,
    timeout: int = 60,
    post_edit_diagnostics: bool = False,
) -> ToolExecutionResult:
    raw_path = str(args.get("path", "")).strip()
    edits = args.get("edits")
    if not raw_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)
    if not isinstance(edits, list) or not edits:
        return ToolExecutionResult(output="Error: non-empty 'edits' array is required", is_error=True)

    kind, payload, cwd = await _posix_read_target(sandbox, raw_path, timeout=timeout)
    if kind == "not_found" or kind == "dir":
        return ToolExecutionResult(output=f"Error: file not found: {raw_path}", is_error=True)
    if kind != "file":
        return ToolExecutionResult(output=str(payload), is_error=True)

    raw_bytes: bytes = payload
    if b"\x00" in raw_bytes[:8192]:
        return ToolExecutionResult(
            output=f"Error: '{raw_path}' appears to be a binary file and cannot be edited as UTF-8 text.",
            is_error=True,
        )
    orig = raw_bytes.decode("utf-8", errors="replace")
    cur = orig
    for i, ed in enumerate(edits):
        if not isinstance(ed, dict):
            return ToolExecutionResult(
                output=f"Error: edit #{i + 1}: invalid edit entry; file unchanged",
                is_error=True,
            )
        old = str(ed.get("old_text", ""))
        new = str(ed.get("new_text", ""))
        cnt = cur.count(old)
        if old and cnt == 0 and "\r\n" in cur and "\r\n" not in old and "\n" in old:
            old_crlf = old.replace("\n", "\r\n")
            cnt = cur.count(old_crlf)
            if cnt > 0:
                old = old_crlf
                new = new.replace("\r\n", "\n").replace("\n", "\r\n")
        if not old or cnt == 0:
            return ToolExecutionResult(
                output=f"Error: edit #{i + 1}: old_text not found (or empty); file unchanged",
                is_error=True,
            )
        if cnt > 1:
            return ToolExecutionResult(
                output=f"Error: edit #{i + 1}: old_text not unique ({cnt} matches); file unchanged",
                is_error=True,
            )
        cur = cur.replace(old, new, 1)

    ok, err = await _posix_write_bytes(
        sandbox, caps, raw_path, cur.encode("utf-8"), timeout=timeout
    )
    if not ok:
        return ToolExecutionResult(output=f"Error: {err}", is_error=True)
    diff = "".join(
        difflib.unified_diff(
            orig.splitlines(True),
            cur.splitlines(True),
            fromfile="a/" + raw_path,
            tofile="b/" + raw_path,
        )
    )[:12000]
    display = _display_posix_path(raw_path, cwd)
    out_text = f"Applied {len(edits)} edits to {display}\n{diff}"
    if post_edit_diagnostics:
        diag = _host_post_edit_diag(raw_path, cur)
        if diag:
            out_text += "\n" + diag
    return ToolExecutionResult(output=out_text)


_GREP_MATCH_LINE_RE = re.compile(r"^(.+?):(\d+):(.*)$")
_GREP_CTX_LINE_RE = re.compile(r"^(.+?)-(\d+)-(.*)$")


async def _posix_grep_search(
    sandbox: HarborExecSandbox,
    args: dict[str, Any],
    *,
    timeout: int = 90,
) -> ToolExecutionResult:
    pattern = str(args.get("pattern", ""))
    if not pattern:
        return ToolExecutionResult(output="Error: 'pattern' is required.", is_error=True)
    raw_base = str(args.get("path") or ".").strip() or "."
    gpat = str(args.get("glob") or "").strip()
    case_insensitive = bool(args.get("case_insensitive", False))
    fixed_strings = bool(args.get("fixed_strings", False))
    files_only = bool(args.get("files_only", False))
    ctx_lines = max(0, min(5, int(args.get("context_lines") or 0)))
    max_res = min(500, max(1, int(args.get("max_results") or 100)))

    if raw_base.startswith("-"):
        raw_base = "./" + raw_base
    base_expr = _posix_path_expr(raw_base)
    pat_quoted = shlex.quote(pattern)
    # Pre-filter basename globs inside `find` to avoid hitting the stdout cap on irrelevant files.
    find_name_filter = ""
    if gpat and "/" not in gpat and "\\" not in gpat and "**" not in gpat:
        find_name_filter = f" -name {shlex.quote(gpat)}"

    flag_lines: list[str] = [
        '_GFLAGS="-l"' if files_only else '_GFLAGS="-n"',
    ]
    if case_insensitive:
        flag_lines.append('_GFLAGS="$_GFLAGS -i"')
    if fixed_strings:
        flag_lines.append('_GFLAGS="$_GFLAGS -F"')
    else:
        flag_lines.append(
            "if printf 'a\\n' | grep -P 'a' >/dev/null 2>&1; then _GFLAGS=\"$_GFLAGS -P\"; "
            'else _GFLAGS="$_GFLAGS -E"; fi'
        )
    if not files_only and ctx_lines > 0:
        flag_lines.append(
            f"if printf 'a\\n' | grep -C 1 'a' >/dev/null 2>&1; then _GFLAGS=\"$_GFLAGS -C {ctx_lines}\"; fi"
        )
    flag_lines.append(
        "if printf 'a\\n' | grep -I 'a' >/dev/null 2>&1; then _GFLAGS=\"$_GFLAGS -I\"; fi"
    )

    cmd = (
        f"_B={base_expr}\n"
        'if [ ! -e "$_B" ]; then\n'
        "  printf '__FORGE_GREP__:NOT_FOUND\\n'\n"
        "  exit 0\n"
        "fi\n"
        "if ! command -v grep >/dev/null 2>&1; then\n"
        "  printf '__FORGE_GREP__:NO_GREP\\n'\n"
        "  exit 0\n"
        "fi\n"
        + "\n".join(flag_lines)
        + "\n"
        "printf '__FORGE_GREP__:OK\\n'\n"
        'if [ -f "$_B" ]; then\n'
        f'  (grep $_GFLAGS -- {pat_quoted} /dev/null "$_B" || true) | head -n 5000\n'
        "else\n"
        f'  (find "$_B" {_FIND_PRUNE_EXPR} -type f{find_name_filter} '
        f"-exec grep $_GFLAGS -- {pat_quoted} /dev/null {{}} + || true) | head -n 5000\n"
        "fi\n"
        "printf '__FORGE_GREP_END__\\n'"
    )
    res = await sandbox.run_command(cmd, timeout=timeout)
    if res.exit_code != 0 and "__FORGE_GREP__:" not in res.stdout:
        err = res.stderr.strip() or res.stdout.strip() or f"grep_search failed (exit={res.exit_code})"
        return ToolExecutionResult(output=f"Error: {err[:1500]}", is_error=True)

    marker = "__FORGE_GREP__:"
    idx = res.stdout.find(marker)
    if idx < 0:
        return ToolExecutionResult(output=f"No matches for {pattern!r}")
    rest = res.stdout[idx + len(marker) :]
    nl = rest.find("\n")
    status_tok = (rest if nl < 0 else rest[:nl]).strip()
    if status_tok == "NOT_FOUND":
        return ToolExecutionResult(output=f"Error: path not found: {raw_base}", is_error=True)
    if status_tok == "NO_GREP":
        return ToolExecutionResult(output="Error: `grep` is not installed in container.", is_error=True)

    body = "" if nl < 0 else rest[nl + 1 :]
    end_idx = body.rfind("__FORGE_GREP_END__")
    if end_idx >= 0:
        body = body[:end_idx]

    lines = [ln for ln in body.splitlines() if ln and ln != "--"]
    if files_only:
        matched_files: set[str] = set()
        for ln in lines:
            rel = _strip_base_prefix(ln.strip(), raw_base)
            if not rel or rel == "/dev/null":
                continue
            if gpat and not match_posix_glob(rel, gpat):
                continue
            matched_files.add(rel)
        ordered = sorted(matched_files)
        return ToolExecutionResult(
            output=f"Matched {len(ordered)} files\n" + "\n".join(ordered[:max_res])
        )

    hits: list[str] = []
    for ln in lines:
        m = _GREP_MATCH_LINE_RE.match(ln)
        is_ctx = False
        if not m and ctx_lines > 0:
            m = _GREP_CTX_LINE_RE.match(ln)
            is_ctx = True
        if not m:
            continue
        raw_fp, lineno, content = m.group(1), m.group(2), m.group(3)
        if raw_fp == "/dev/null":
            continue
        rel = _strip_base_prefix(raw_fp, raw_base)
        if gpat and not match_posix_glob(rel, gpat):
            continue
        if len(hits) < max_res:
            hits.append(f"{rel}:{lineno}:{content[:240]}")

    if not hits and not fixed_strings and res.stderr.strip():
        # Retry as fixed string when user passed a regex incompatible with POSIX ERE/PCRE.
        return await _posix_grep_search(
            sandbox, {**args, "fixed_strings": True}, timeout=timeout
        )
    return ToolExecutionResult(output="\n".join(hits) if hits else f"No matches for {pattern!r}")


async def _posix_glob_files(
    sandbox: HarborExecSandbox,
    args: dict[str, Any],
    *,
    timeout: int = 90,
) -> ToolExecutionResult:
    pattern = str(args.get("pattern", "")).strip()
    if not pattern:
        return ToolExecutionResult(output="Error: 'pattern' is required.", is_error=True)
    raw_base = str(args.get("path") or ".").strip() or "."
    max_res = min(1000, max(1, int(args.get("max_results") or 200)))

    if raw_base.startswith("-"):
        raw_base = "./" + raw_base
    base_expr = _posix_path_expr(raw_base)
    cmd = (
        f"_B={base_expr}\n"
        'if [ ! -e "$_B" ]; then\n'
        "  printf '__FORGE_GLOB__:NOT_FOUND\\n'\n"
        "else\n"
        "  printf '__FORGE_GLOB__:OK\\n'\n"
        '  if [ -f "$_B" ]; then\n'
        '    printf \'%s\\n\' "$_B"\n'
        "  else\n"
        f'    find "$_B" {_FIND_PRUNE_EXPR} -type f -print | head -n 20000\n'
        "  fi\n"
        "  printf '__FORGE_GLOB_END__\\n'\n"
        "fi"
    )
    res = await sandbox.run_command(cmd, timeout=timeout)
    if res.exit_code != 0 and "__FORGE_GLOB__:" not in res.stdout:
        err = res.stderr.strip() or res.stdout.strip() or f"glob_files failed (exit={res.exit_code})"
        return ToolExecutionResult(output=f"Error: {err[:1500]}", is_error=True)

    marker = "__FORGE_GLOB__:"
    idx = res.stdout.find(marker)
    if idx < 0:
        return ToolExecutionResult(output=f"No files matched pattern '{pattern}'")
    rest = res.stdout[idx + len(marker) :]
    nl = rest.find("\n")
    status_tok = (rest if nl < 0 else rest[:nl]).strip()
    if status_tok == "NOT_FOUND":
        return ToolExecutionResult(output=f"Error: path not found: {raw_base}", is_error=True)

    body = "" if nl < 0 else rest[nl + 1 :]
    end_idx = body.rfind("__FORGE_GLOB_END__")
    if end_idx >= 0:
        body = body[:end_idx]

    matches: list[str] = []
    for raw_entry in body.splitlines():
        entry = raw_entry.strip()
        if not entry:
            continue
        rel = _strip_base_prefix(entry, raw_base)
        if any(part in _SKIP_DIRS for part in rel.split("/")):
            continue
        if match_posix_glob(rel, pattern):
            matches.append(rel if raw_base in {"", "."} else entry)

    matches.sort()
    shown = matches[:max_res]
    return ToolExecutionResult(
        output="\n".join(shown) if shown else f"No files matched pattern '{pattern}'"
    )


async def _dispatch_posix_op(
    sandbox: HarborExecSandbox,
    caps: _ContainerCaps,
    op: str,
    args: dict[str, Any],
    *,
    timeout: int,
    post_edit_diagnostics: bool = False,
) -> ToolExecutionResult:
    if op == "read_file":
        return await _posix_read_file(sandbox, args, timeout=timeout)
    if op == "write_file":
        return await _posix_write_file(sandbox, caps, args, timeout=max(timeout, 60), post_edit_diagnostics=post_edit_diagnostics)
    if op == "edit_file":
        return await _posix_edit_file(sandbox, caps, args, timeout=max(timeout, 60), post_edit_diagnostics=post_edit_diagnostics)
    if op == "multi_edit":
        return await _posix_multi_edit(sandbox, caps, args, timeout=max(timeout, 60), post_edit_diagnostics=post_edit_diagnostics)
    if op == "grep_search":
        return await _posix_grep_search(sandbox, args, timeout=timeout)
    if op == "glob_files":
        return await _posix_glob_files(sandbox, args, timeout=timeout)
    return ToolExecutionResult(output=f"Error: Unknown op: {op}", is_error=True)


def _make_file_handler(
    environment: Any,
    op: str,
    sandbox: HarborExecSandbox | None = None,
    *,
    post_edit_diagnostics: bool = False,
):
    async def _handler(args: dict[str, Any], _ctx: Any) -> ToolExecutionResult:
        sb = sandbox or HarborExecSandbox(environment)
        caps = await _detect_container_caps(sb)
        timeout = 90 if op in {"grep_search", "glob_files"} else 30

        # Route oversized writes/edits through chunked POSIX + host-Python path so no
        # single `environment.exec(command=...)` call can exceed Linux MAX_ARG_STRLEN (128 KB).
        if op == "write_file":
            content = str(args.get("content", ""))
            if not caps.python_bin or len(content.encode("utf-8")) > _MAX_INLINE_BYTES:
                return await _posix_write_file(sb, caps, args, timeout=max(timeout, 60), post_edit_diagnostics=post_edit_diagnostics)
        elif op in {"edit_file", "multi_edit"}:
            payload_size = len(json.dumps(args, ensure_ascii=False).encode("utf-8"))
            if not caps.python_bin or payload_size > _MAX_INLINE_BYTES:
                return await _dispatch_posix_op(sb, caps, op, args, timeout=max(timeout, 60), post_edit_diagnostics=post_edit_diagnostics)
        elif not caps.python_bin:
            return await _dispatch_posix_op(sb, caps, op, args, timeout=timeout, post_edit_diagnostics=post_edit_diagnostics)

        # Path A: single-invocation stdin-heredoc Python inside container.
        payload_dict: dict[str, Any] = {"op": op, **args}
        payload_dict["post_edit_diagnostics"] = bool(post_edit_diagnostics)
        res = await sb.run_command(
            _py_command(_CONTAINER_PY, payload_dict, python_bin=caps.python_bin),
            timeout=timeout,
        )
        if "__FORGE_NO_PY__" in res.stdout or (res.exit_code == 127 and "__FORGE_JSON__" not in res.stdout):
            fallback_caps = _ContainerCaps(python_bin="", b64_tool=caps.b64_tool)
            _set_cached_caps(sb, fallback_caps)
            return await _dispatch_posix_op(sb, fallback_caps, op, args, timeout=timeout, post_edit_diagnostics=post_edit_diagnostics)
        if res.exit_code != 0 or not res.stdout.strip():
            err = res.stderr.strip() or res.stdout.strip() or f"container exec failed (exit={res.exit_code})"
            return ToolExecutionResult(output=f"Error: {err[:1500]}", is_error=True)
        idx = res.stdout.rfind("__FORGE_JSON__")
        if idx < 0:
            return ToolExecutionResult(output=res.stdout[-8000:], is_error=res.exit_code != 0)
        raw = res.stdout[idx + len("__FORGE_JSON__") :].strip().splitlines()[0]
        try:
            data = json.loads(raw)
            return ToolExecutionResult(
                output=str(data.get("output", "")),
                is_error=bool(data.get("is_error")),
            )
        except json.JSONDecodeError:
            return ToolExecutionResult(output=raw[:4000], is_error=True)

    return _handler


VALID_HARNESS_PROFILES = ("baseline_react", "minimal", "full_harness")

_HARNESS_PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "baseline_react": {
        "enable_skills": False,
        "enable_explorer": False,
        "include_todo_tool": False,
        "enable_failure_reflexion": False,
        "enable_step_budget_guard": False,
        "post_edit_diagnostics": False,
        "doom_loop_threshold": 999,
        "compact_threshold_tokens": -1,
        "base_tools": ("run_bash", "read_file", "write_file", "edit_file"),
    },
    "minimal": {
        "enable_skills": False,
        "enable_explorer": False,
        "include_todo_tool": False,
        "enable_failure_reflexion": False,
        "enable_step_budget_guard": True,
        "post_edit_diagnostics": False,
        "doom_loop_threshold": 4,
        "compact_threshold_tokens": 0,
        "base_tools": (
            "run_bash",
            "read_file",
            "write_file",
            "edit_file",
            "multi_edit",
            "grep_search",
            "glob_files",
        ),
    },
    "full_harness": {
        "enable_skills": False,
        "enable_explorer": False,
        "include_todo_tool": True,
        "enable_failure_reflexion": True,
        "enable_step_budget_guard": True,
        "post_edit_diagnostics": True,
        "doom_loop_threshold": 4,
        "compact_threshold_tokens": 0,
        "base_tools": (
            "run_bash",
            "read_file",
            "write_file",
            "edit_file",
            "multi_edit",
            "grep_search",
            "glob_files",
        ),
    },
}


def resolve_harbor_profile_config(
    profile: str | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    """Resolve effective Harbor harness profile settings (`baseline_react` | `minimal` | `full_harness`)."""
    raw = str(profile or "minimal").strip().lower() or "minimal"
    if raw not in _HARNESS_PROFILE_DEFAULTS:
        raise ValueError(
            f"Unsupported harness_profile '{profile}'. Expected one of: {', '.join(VALID_HARNESS_PROFILES)}."
        )
    cfg = dict(_HARNESS_PROFILE_DEFAULTS[raw])
    cfg["harness_profile"] = raw
    for key in (
        "enable_skills",
        "enable_explorer",
        "include_todo_tool",
        "enable_failure_reflexion",
        "enable_step_budget_guard",
        "post_edit_diagnostics",
    ):
        if key in overrides and overrides[key] is not None:
            cfg[key] = _parse_bool(overrides[key], bool(cfg[key]))
    for key in ("doom_loop_threshold", "compact_threshold_tokens"):
        if key in overrides and overrides[key] is not None:
            cfg[key] = int(overrides[key])
    return cfg


class ForgeAgentHarborAgent(BaseAgent):
    """External Harbor agent running ForgeAgent's native loop against task containers."""

    capabilities = AgentCapabilities(skills=True)

    @staticmethod
    def name() -> str:
        return "forge-agent"

    def version(self) -> str | None:
        return f"{__version__}-harbor"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raw_profile = kwargs.pop("harness_profile", None)
        explicit_overrides: dict[str, Any] = {}
        for k in (
            "enable_skills",
            "enable_explorer",
            "include_todo_tool",
            "enable_failure_reflexion",
            "enable_step_budget_guard",
            "post_edit_diagnostics",
            "doom_loop_threshold",
            "compact_threshold_tokens",
        ):
            if k in kwargs:
                explicit_overrides[k] = kwargs.pop(k)
        prof = resolve_harbor_profile_config(raw_profile, **explicit_overrides)

        self.harness_profile: str = str(prof["harness_profile"])
        self._profile_base_tools: tuple[str, ...] = tuple(prof["base_tools"])
        self.max_steps = int(kwargs.pop("max_steps", 80))
        self.max_token_budget = int(kwargs.pop("max_token_budget", 0))
        self.compact_threshold_tokens = int(prof["compact_threshold_tokens"])
        self.tool_output_max_chars = int(kwargs.pop("tool_output_max_chars", 16_000))
        self.dotenv_path = _resolve_dotenv_path(str(kwargs.pop("dotenv_path", "") or ""))
        self.enable_skills = bool(prof["enable_skills"])
        self.enable_explorer = bool(prof["enable_explorer"])
        self.include_todo_tool = bool(prof["include_todo_tool"])
        self.enable_failure_reflexion = bool(prof["enable_failure_reflexion"])
        self.enable_step_budget_guard = bool(prof["enable_step_budget_guard"])
        self.post_edit_diagnostics = bool(prof["post_edit_diagnostics"])
        self.doom_loop_threshold = int(prof["doom_loop_threshold"])
        self.explorer_model = str(kwargs.pop("explorer_model", "") or "").strip()
        self.reviewer_model = str(kwargs.pop("reviewer_model", "") or "").strip()
        self.compactor_model = str(kwargs.pop("compactor_model", "") or "").strip()
        raw_skills_dir = kwargs.pop("skills_dir", None)
        raw_perm = str(kwargs.pop("permission_mode", "turbo") or "turbo").strip().lower()
        self.permission_mode = raw_perm if raw_perm in {"strict", "default", "auto", "turbo"} else "turbo"
        self.allow_web_fetch = _parse_bool(kwargs.pop("allow_web_fetch", False), False)
        super().__init__(*args, **kwargs)
        # Assign AFTER super().__init__ so Harbor 0.32 BaseAgent(skills_dir=None) cannot clobber it to None.
        self.skills_dir = str(getattr(self, "skills_dir", None) or raw_skills_dir or "").strip()

    async def setup(self, environment: Any) -> None:
        # Sanity check: confirm we can execute commands in the container and locate cwd.
        logs_dir = Path(self.logs_dir)
        logs_dir.mkdir(parents=True, exist_ok=True)
        res = await environment.exec(command="pwd && ls -la | head -20", timeout_sec=30)
        (logs_dir / "forge_setup_env.txt").write_text(
            f"return_code={res.return_code}\n{res.stdout or ''}\n{res.stderr or ''}",
            encoding="utf-8",
        )

    def _build_settings(self, model_name: str | None) -> Settings:
        dotenv: str | None = None
        if self.dotenv_path:
            try:
                if Path(self.dotenv_path).is_file():
                    dotenv = self.dotenv_path
            except OSError:
                dotenv = None
        env_map = dict(self._extra_env or {})
        updates: dict[str, Any] = {
            "forge_db_path": str(Path(self.logs_dir) / "forge_state" / "forge.db"),
            "forge_auto_compact_threshold": True,
            "forge_tool_output_max_chars": self.tool_output_max_chars,
            "forge_max_steps": self.max_steps,
            "forge_max_token_budget": self.max_token_budget,
            "forge_max_cost_usd": 0.0,
        }
        for key, target in (
            ("OPENAI_API_KEY", "openai_api_key"),
            ("OPENAI_BASE_URL", "openai_base_url"),
            ("FORGE_MODEL", "forge_model"),
        ):
            if env_map.get(key):
                updates[target] = env_map[key]
        if model_name:
            clean = model_name.strip()
            for prefix in (
                "openai/", "anthropic/", "openrouter/", "hosted_vllm/",
                "together_ai/", "fireworks_ai/", "litellm_proxy/",
            ):
                if clean.lower().startswith(prefix):
                    clean = clean[len(prefix):]
                    break
            if clean.strip():
                updates["forge_model"] = clean.strip()
        if self.explorer_model:
            updates["forge_explorer_model"] = self.explorer_model
        if self.reviewer_model:
            updates["forge_reviewer_model"] = self.reviewer_model
        if self.compactor_model:
            updates["forge_compactor_model"] = self.compactor_model
        settings = Settings(_env_file=dotenv, **updates)
        if self.compact_threshold_tokens == 0:
            settings.model_fields_set.discard("forge_compact_threshold_tokens")
            settings.model_fields_set.add("forge_auto_compact_threshold")
        return settings

    async def run(self, instruction: str, environment: Any, context: Any) -> None:
        logs_dir = Path(self.logs_dir)
        logs_dir.mkdir(parents=True, exist_ok=True)
        settings = self._build_settings(self.model_name)
        if not self.model_name:
            self.model_name = settings.forge_model

        sandbox = HarborExecSandbox(environment)
        store = SessionStore(Path(self.logs_dir) / "forge_state" / "session.db")
        llm_cfg = RuntimeLLMConfig(
            settings, config_path=logs_dir / "forge_state" / "nonexistent_llm_config.json"
        )
        owned_llm_clients: list[Any] = []
        session: dict[str, Any] | None = None
        harness: Any = None
        run_res: Any = None
        summary: dict[str, Any] = {
            "model": settings.forge_model,
            "harness_profile": self.harness_profile,
            "max_steps": self.max_steps,
            "max_token_budget": self.max_token_budget,
            "permission_mode": self.permission_mode,
            "enable_skills": self.enable_skills,
            "enable_explorer": self.enable_explorer,
            "include_todo_tool": self.include_todo_tool,
            "enable_failure_reflexion": self.enable_failure_reflexion,
            "enable_step_budget_guard": self.enable_step_budget_guard,
            "post_edit_diagnostics": self.post_edit_diagnostics,
            "doom_loop_threshold": self.doom_loop_threshold,
            "tools": [],
            "status": "pending",
        }
        try:
            role_clients, created_clients = llm_cfg.build_role_clients(
                provider="openai",
                fallback_model=settings.forge_model,
            )
            owned_llm_clients.extend(created_clients)
            llm = role_clients["main"]

            if self.compact_threshold_tokens == 0:
                compact_override: int | None = None
            elif self.compact_threshold_tokens < 0:
                compact_override = 10_000_000
            else:
                compact_override = self.compact_threshold_tokens

            # ExplorerSubagent's built-in handlers read the HOST filesystem; never expose it
            # from inside a Harbor container sandbox where `/app` lives on the container.
            harbor_enable_explorer = False
            assemble_kwargs: dict[str, Any] = {
                "cfg": settings,
                "llm": llm,
                "sandbox": sandbox,
                "store": store,
                "approvals": ApprovalManager(),
                "require_approval_for_edits": False,
                "enable_skills": self.enable_skills,
                "enable_explorer": harbor_enable_explorer,
                "enable_worker_subagent": False,
                "include_todo_tool": self.include_todo_tool,
                "enable_episodic_memory": False,
                "compact_threshold_tokens": compact_override,
                "doom_loop_threshold": self.doom_loop_threshold,
                "max_steps": self.max_steps,
                "permission_mode": self.permission_mode,
                "use_personal_context": False,
                "use_user_permissions": False,
                "use_user_post_hooks": False,
                "session_id": None,
            }
            if _supports_kwarg(assemble_harness, "allow_container_secrets"):
                assemble_kwargs["allow_container_secrets"] = True
            if _supports_kwarg(assemble_harness, "reraise_cancelled"):
                assemble_kwargs["reraise_cancelled"] = True
            if _supports_kwarg(assemble_harness, "budget_counts_cached_tokens"):
                assemble_kwargs["budget_counts_cached_tokens"] = False
            if _supports_kwarg(assemble_harness, "explorer_llm"):
                assemble_kwargs["explorer_llm"] = role_clients.get("explorer")
            if _supports_kwarg(assemble_harness, "reviewer_llm"):
                assemble_kwargs["reviewer_llm"] = role_clients.get("reviewer")
            if _supports_kwarg(assemble_harness, "compactor_llm"):
                assemble_kwargs["compactor_llm"] = role_clients.get("compactor")
            if _supports_kwarg(assemble_harness, "enable_failure_reflexion"):
                assemble_kwargs["enable_failure_reflexion"] = self.enable_failure_reflexion
            if _supports_kwarg(assemble_harness, "enable_step_budget_guard"):
                assemble_kwargs["enable_step_budget_guard"] = self.enable_step_budget_guard
            if _supports_kwarg(assemble_harness, "post_edit_diagnostics"):
                assemble_kwargs["post_edit_diagnostics"] = self.post_edit_diagnostics

            harness, _ = assemble_harness(**assemble_kwargs)

            keep = set(self._profile_base_tools)
            if self.enable_skills:
                keep.add("load_skill")
            if self.include_todo_tool:
                keep.add("todo_write")
            if self.allow_web_fetch:
                keep.add("web_fetch")

            for name in list(harness.tools.list_names()):
                if name not in keep:
                    harness.tools.unregister(name)

            file_defaults = {t.name: t for t in self._default_file_tools()}
            for tname, tool in file_defaults.items():
                if tname not in keep:
                    continue
                harness.tools.register(
                    Tool(
                        name=tool.name,
                        description=tool.description,
                        parameters=tool.parameters,
                        handler=_make_file_handler(
                            environment,
                            tname,
                            sandbox=sandbox,
                            post_edit_diagnostics=self.post_edit_diagnostics,
                        ),
                        read_only=tool.read_only,
                    )
                )

            session = store.create_session(
                workspace="/app",
                title=f"harbor:{settings.forge_model}",
                sandbox_mode="docker",
                provider="openai",
                model=settings.forge_model,
            )

            async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
                return ApprovalResult(approved=True, comment="Auto-approved in isolated Harbor task container")

            tool_list = sorted(harness.tools.list_names())
            file_tool_names = {"read_file", "write_file", "edit_file", "multi_edit", "grep_search", "glob_files"}
            file_tools_desc = ", ".join(f"`{n}`" for n in sorted(tool_list) if n in file_tool_names)
            skills_hint = ""
            eff_skills_dir = self.skills_dir or str(getattr(environment, "skills_dir", "") or "").strip()
            if eff_skills_dir:
                locate_tool = "`glob_files` or `read_file`" if "glob_files" in tool_list else "`read_file` or `run_bash` (`find`/`ls`)"
                skills_hint = (
                    f"\n- Task-provided local skill files are located at `{eff_skills_dir}`; "
                    f"inspect relevant `SKILL.md` / reference files there via {locate_tool} when helpful."
                )

            prompt = (
                instruction.rstrip()
                + "\n\n[Execution Environment Notes]\n"
                "- You are running inside the task's Linux container. `run_bash` executes in the container's default working directory.\n"
                + (
                    f"- Container file tools ({file_tools_desc}) operate on the container filesystem; pass absolute paths (e.g. `/app/...`, `/etc/...`) when unsure of the current directory. For files outside those tools, use `run_bash`.\n"
                    if file_tools_desc
                    else "- Use `run_bash` to read/write files and inspect the container filesystem (`/app`, `/etc`, etc.).\n"
                )
                + "- Verify your deliverables by running commands/tests yourself before finishing. If the task requires a background daemon/service to be running when you finish, start it detached (e.g. `nohup ... >/tmp/svc.log 2>&1 &`) and verify it responds.\n"
                "- Do not look up benchmark solutions online; solve from the requirements and local workspace."
                + skills_hint
            )

            summary["tools"] = tool_list
            run_kwargs: dict[str, Any] = {
                "session_id": session["id"],
                "user_input": prompt,
                "inline_approval_resolver": _auto_approve,
            }
            if _supports_kwarg(harness.run, "reraise_cancelled"):
                run_kwargs["reraise_cancelled"] = True

            run_res = await harness.run(**run_kwargs)
            if getattr(run_res, "status", None) == "cancelled":
                raise asyncio.CancelledError("ForgeAgent run cancelled")

            summary.update(
                {
                    "status": run_res.status,
                    "steps": run_res.steps,
                    "total_tokens": run_res.total_tokens,
                    "prompt_tokens": run_res.prompt_tokens,
                    "completion_tokens": run_res.completion_tokens,
                    "cached_tokens": run_res.cached_tokens,
                    "cache_prompt_tokens": run_res.cache_prompt_tokens,
                    "cache_hit_rate": (
                        round(run_res.cached_tokens / run_res.cache_prompt_tokens, 4)
                        if run_res.cache_prompt_tokens
                        else None
                    ),
                    "estimated_cost_usd": run_res.estimated_cost_usd,
                    "final_answer": (run_res.final_answer or "")[:8000],
                }
            )
        except asyncio.CancelledError:
            summary["status"] = "timeout_or_cancelled"
            raise
        except Exception as exc:
            summary["status"] = "exception"
            summary["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            await close_llm_clients(owned_llm_clients)
            traces = store.get_traces(session["id"]) if session else []
            if run_res is None or summary.get("status") in {"timeout_or_cancelled", "exception"}:
                recovered = _summarize_traces_usage(traces)
                for key in (
                    "steps",
                    "total_tokens",
                    "prompt_tokens",
                    "completion_tokens",
                    "cached_tokens",
                    "cache_prompt_tokens",
                    "estimated_cost_usd",
                ):
                    summary.setdefault(key, recovered[key])
                if "cache_hit_rate" not in summary:
                    c_prompt = int(summary.get("cache_prompt_tokens") or 0)
                    c_hits = int(summary.get("cached_tokens") or 0)
                    summary["cache_hit_rate"] = round(c_hits / c_prompt, 4) if c_prompt else None
            summary["tool_calls"] = sum(1 for t in traces if t["kind"] in {"tool", "mcp"})
            if context is not None:
                context.n_input_tokens = int(summary.get("prompt_tokens") or 0)
                context.n_output_tokens = int(summary.get("completion_tokens") or 0)
                context.n_cache_tokens = int(summary.get("cached_tokens") or 0)
                context.cost_usd = float(summary.get("estimated_cost_usd") or 0.0)
                context.metadata = {
                    k: summary.get(k)
                    for k in ("harness_profile", "status", "steps", "total_tokens", "cache_hit_rate")
                }
            (logs_dir / "forge_summary.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            (logs_dir / "forge_traces.json").write_text(
                json.dumps(traces, ensure_ascii=False, indent=2), encoding="utf-8"
            )

    @staticmethod
    def _default_file_tools() -> list[Any]:
        reg = build_default_registry()
        names = ("read_file", "write_file", "edit_file", "multi_edit", "grep_search", "glob_files")
        return [reg.get(n) for n in names if reg.get(n) is not None]
