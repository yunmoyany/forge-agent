"""Real Cloud API E2E Verification Suite for Harbor Bridge + ForgeAgent Bugfixes (`pytest -m live`).

Runs end-to-end against the real cloud API configured in `.env` (Aliyun Qianwen
`maas.qianwenaiapi.com/compatible-mode/v1`, model `deepseek-v4.1-flash-1214`):
1. Remote filesystem (`remote_filesystem=True`) eliminates false host-side PostToolUse hook errors
   and `allow_container_secrets=True` unblocks container `.key`/`.pem` operations while keeping
   catastrophic command & host `deny_data_dirs` protections intact, with KV-Cache `stable` on step 2+.
2. Minimal containers without Python (`has_python=False`) succeed across all file tools via pure
   POSIX fallback with zero `python3: not found` errors, and >150 KB writes stay <100 KB per exec.
3. Cache-aware token budget (`effective_tokens = (prompt - cached) + completion`), one-shot
   `step_budget_nudge` at `wrap_up_step - 1` without busting KV-Cache, and `CancelledError`
   re-raise + trace-based usage recovery in `ForgeAgentHarborAgent.run()`.
4. `scripts.summarize_harbor_run.main()` with real live artifacts + custom-model trial + missing
   trial + swallowed-timeout pass.
"""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from integrations.harbor_bridge.forge_harbor_agent import (
    ForgeAgentHarborAgent,
    HarborExecSandbox,
    _SKIP_DIRS,
    _make_file_handler,
)
from scripts.summarize_harbor_run import main as summarize_main
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    url_low = live_cfg.base_url.lower()
    assert "api.deepseek.com" not in url_low, "Must NEVER call DeepSeek official API"
    assert "localhost" not in url_low and "127.0.0.1" not in url_low, "Must call real cloud API, not local/Ollama"
    assert live_cfg.api_key.strip(), "Cloud API key is required"


async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="live harbor verification auto-approved")


def _live_extra_env(live_cfg: LiveLLMConfig) -> dict[str, str]:
    return {
        "OPENAI_API_KEY": live_cfg.api_key,
        "OPENAI_BASE_URL": live_cfg.base_url,
        "FORGE_MODEL": live_cfg.model,
    }


def _decode_posix_printf(fmt: str) -> bytes:
    """Decode POSIX `printf -- '<fmt>'` string emitted by `_printf_escape_bytes`."""
    out = bytearray()
    i = 0
    n = len(fmt)
    while i < n:
        ch = fmt[i]
        if ch == "%" and i + 1 < n and fmt[i + 1] == "%":
            out.append(ord("%"))
            i += 2
        elif ch == "\\" and i + 1 < n:
            if fmt[i + 1] == "\\":
                out.append(ord("\\"))
                i += 2
            else:
                oct_digits = fmt[i + 1 : i + 4]
                out.append(int(oct_digits, 8))
                i += 1 + len(oct_digits)
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    return bytes(out)


def _split_shell_ops(cmd: str) -> list[tuple[str, str]]:
    """Quote-aware splitter returning `[(clause, next_op), ...]` for `;`, `&&`, `||`, newlines."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    esc = False
    i = 0
    n = len(cmd)

    def _flush(op: str) -> None:
        seg = "".join(buf).strip()
        buf.clear()
        if seg:
            parts.append((seg, op))

    while i < n:
        ch = cmd[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            esc = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in (";", "\n"):
                _flush(";")
                i += 1
                continue
            if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
                _flush("&&")
                i += 2
                continue
            if ch == "|" and i + 1 < n and cmd[i + 1] == "|":
                _flush("||")
                i += 2
                continue
        buf.append(ch)
        i += 1
    _flush("")
    return parts


def _split_pipe(clause: str) -> list[str]:
    """Quote-aware split on single unquoted `|`."""
    segs: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    esc = False
    for ch in clause:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            esc = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if ch == "|" and not in_single and not in_double:
            segs.append("".join(buf).strip())
            buf.clear()
            continue
        buf.append(ch)
    if buf:
        segs.append("".join(buf).strip())
    return [s for s in segs if s]


class _LiveFakeContainer:
    """Pure-Python virtual Linux container mapped inside `tmp_path` (works on Windows without WSL).

    Maps container `/app` -> `<root>/app` (distinct from host `/app`), supporting:
    - Capability probe (`_CAPS_PROBE_CMD`)
    - Path A stdin-heredoc Python (`<<'__FORGE_EOF__'`) when `has_python=True`
    - Path B pure POSIX fallback (`__FORGE_RF__`, `set -e\\n_T=`, `__FORGE_GREP__`, `__FORGE_GLOB__`)
    - Common `run_bash` commands (`ls`, `cat`, `pwd`, `cd`, `head`, `tail`, `wc`, `mkdir`, `mv`,
      `cp`, `rm`, `find`, `grep`, `test`, `echo`, `base64`, and `python3`/`python` when enabled).
    """

    def __init__(
        self,
        root: Path,
        *,
        has_python: bool = True,
        b64_tool: str = "base64",
    ) -> None:
        self.fs_root = root.resolve()
        self.app_dir = self.fs_root / "app"
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self.has_python = has_python
        self.b64_tool = b64_tool
        self.commands: list[str] = []
        self.trap_next_exec: bool = False
        self.trapped_event: asyncio.Event = asyncio.Event()

    def _map_virtual_path(self, raw: str, cwd: Path | None = None) -> Path:
        base_cwd = cwd or self.app_dir
        s = str(raw or ".").strip().replace("\\", "/")
        if s in ("", "."):
            return base_cwd
        if s == "~" or s == "$HOME":
            return self.app_dir
        if s.startswith("~/"):
            return self.app_dir / s[2:]
        if s.startswith("$HOME/"):
            return self.app_dir / s[6:]
        if s in ("/app", "/app/"):
            return self.app_dir
        if s.startswith("/app/"):
            return self.app_dir / s[5:]
        if s.startswith("/"):
            return self.fs_root / s.lstrip("/")
        return (base_cwd / s).resolve()

    def _to_virtual_display(self, p: Path) -> str:
        try:
            rel = p.resolve().relative_to(self.app_dir.resolve()).as_posix()
            return "/app" if rel == "." else f"/app/{rel}"
        except ValueError:
            try:
                rel = p.resolve().relative_to(self.fs_root.resolve()).as_posix()
                return "/" if rel == "." else f"/{rel}"
            except ValueError:
                return p.as_posix()

    def _normalize_output_paths(self, text: str) -> str:
        app_win = str(self.app_dir)
        app_posix = self.app_dir.as_posix()
        root_win = str(self.fs_root)
        root_posix = self.fs_root.as_posix()
        out = text
        for prefix, repl in (
            (app_win, "/app"),
            (app_posix, "/app"),
            (root_win, ""),
            (root_posix, ""),
        ):
            if prefix and prefix in out:
                out = out.replace(prefix, repl)
        # Convert any remaining Windows backslashes inside virtual `/app\...` paths to POSIX `/`
        out = re.sub(r"/app\\([^\s\"'`,;:\)]*)", lambda m: "/app/" + m.group(1).replace("\\", "/"), out)
        return out

    def _resolve_shell_expr(self, expr: str) -> Path:
        raw = expr.strip()
        if raw.startswith('"$HOME"/'):
            rest = shlex.split(raw[len('"$HOME"/') :])[0]
            return self.app_dir / rest
        if raw == '"$HOME"':
            return self.app_dir
        tok = shlex.split(raw)[0]
        return self._map_virtual_path(tok)

    def _rewrite_python_code_paths(self, code: str) -> str:
        app_posix = self.app_dir.as_posix()
        # Replace quoted '/app' and "/app" prefixes inside Python snippets with host-mapped path.
        code = re.sub(r'(["\'])/app/', lambda m: f"{m.group(1)}{app_posix}/", code)
        code = re.sub(r'(["\'])/app(["\'])', lambda m: f"{m.group(1)}{app_posix}{m.group(2)}", code)
        return code

    async def exec(self, command: str, timeout_sec: int | None = None, **kwargs: Any):
        self.commands.append(command)

        if self.trap_next_exec:
            self.trapped_event.set()
            await asyncio.sleep(60)
            return SimpleNamespace(return_code=0, stdout="", stderr="")

        # 1. Capability probe
        if "__FORGE_CAPS__:" in command:
            py_s = "python3" if self.has_python else "NONE"
            b64_s = self.b64_tool or "NONE"
            return SimpleNamespace(
                return_code=0,
                stdout=f"__FORGE_CAPS__:{py_s}:{b64_s}\n",
                stderr="",
            )

        # 2. Path A: stdin-heredoc Python command
        if "<<'__FORGE_EOF__'" in command:
            assert "|| python " not in command, "must not double-execute via || python"
            if not self.has_python:
                return SimpleNamespace(return_code=127, stdout="__FORGE_NO_PY__\n", stderr="")
            m = re.search(r"<<'__FORGE_EOF__'\n(.*)\n__FORGE_EOF__", command, re.DOTALL)
            assert m, f"malformed stdin heredoc command: {command[:200]}"
            script = m.group(1)
            mapper_snippet = (
                f"_VAPP = {json.dumps(self.app_dir.as_posix())}\n"
                f"_VROOT = {json.dumps(self.fs_root.as_posix())}\n"
                "def _forge_vmap(_p):\n"
                "    _s = str(_p or '.').replace('\\\\', '/')\n"
                "    if _s in ('/app', '/app/'):\n"
                "        return _VAPP\n"
                "    if _s.startswith('/app/'):\n"
                "        return _VAPP + '/' + _s[5:]\n"
                "    if _s.startswith('/'):\n"
                "        return _VROOT + _s\n"
                "    return _p\n"
                "if isinstance(_FORGE_PAYLOAD, dict) and _FORGE_PAYLOAD.get('path'):\n"
                "    _FORGE_PAYLOAD['path'] = _forge_vmap(_FORGE_PAYLOAD['path'])\n"
            )
            patched = script.replace("payload = _FORGE_PAYLOAD", mapper_snippet + "payload = _FORGE_PAYLOAD", 1)
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-",
                cwd=str(self.app_dir),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(patched.encode("utf-8")), timeout=timeout_sec or 30
            )
            stdout_s = out_b.decode("utf-8", errors="replace")
            stderr_s = err_b.decode("utf-8", errors="replace")
            idx = stdout_s.rfind("__FORGE_JSON__")
            if idx >= 0:
                prefix = stdout_s[:idx]
                raw_json = stdout_s[idx + len("__FORGE_JSON__") :].strip().splitlines()[0]
                try:
                    data = json.loads(raw_json)
                    data["output"] = self._normalize_output_paths(str(data.get("output", "")))
                    stdout_s = prefix + "__FORGE_JSON__" + json.dumps(data, ensure_ascii=False) + "\n"
                except json.JSONDecodeError:
                    stdout_s = self._normalize_output_paths(stdout_s)
            return SimpleNamespace(
                return_code=proc.returncode,
                stdout=stdout_s,
                stderr=self._normalize_output_paths(stderr_s),
            )

        # 3. Path B: POSIX read_file / dir listing
        if "__FORGE_RF__:" in command:
            m = re.search(r"^_T=(.+)$", command, re.MULTILINE)
            assert m, f"missing _T in read command: {command[:200]}"
            target = self._resolve_shell_expr(m.group(1))
            if not target.exists():
                return SimpleNamespace(return_code=0, stdout="__FORGE_RF__:NOT_FOUND\n", stderr="")
            if target.is_dir():
                rows = [("D:" if c.is_dir() else "F:") + c.name for c in target.iterdir()]
                return SimpleNamespace(
                    return_code=0,
                    stdout="__FORGE_RF__:DIR:/app\n" + "\n".join(rows) + "\n__FORGE_RF_END__\n",
                    stderr="",
                )
            raw = target.read_bytes()
            if len(raw) > 5 * 1024 * 1024:
                return SimpleNamespace(
                    return_code=0, stdout=f"__FORGE_RF__:TOO_LARGE:{len(raw)}\n", stderr=""
                )
            if self.b64_tool:
                b64 = base64.b64encode(raw).decode("ascii")
                return SimpleNamespace(
                    return_code=0,
                    stdout=f"__FORGE_RF__:B64:/app\n{b64}\n__FORGE_RF_END__\n",
                    stderr="",
                )
            return SimpleNamespace(
                return_code=0,
                stdout=f"__FORGE_RF__:RAW:/app\n{raw.decode('utf-8', errors='replace')}\n__FORGE_RF_END__\n",
                stderr="",
            )

        # 4. Path B / chunked write_file (base64 heredoc, printf fallback, empty file)
        if command.startswith("set -e\n_T="):
            m = re.search(r"^_T=(.+)$", command, re.MULTILINE)
            assert m
            target = self._resolve_shell_expr(m.group(1))
            if ': > "$_T"' in command:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"")
                return SimpleNamespace(return_code=0, stdout="", stderr="")

            tmp_m = re.search(r"\$\{_T\}\.forge_tmp_([0-9a-f]+)", command)
            dest = target.parent / f"{target.name}.forge_tmp_{tmp_m.group(1)}" if tmp_m else target
            dest.parent.mkdir(parents=True, exist_ok=True)
            is_append = " >> " in command

            if "<<'__FORGE_B64__'" in command:
                bm = re.search(r"<<'__FORGE_B64__'\n(.*?)\n__FORGE_B64__", command, re.DOTALL)
                assert bm
                chunk_bytes = base64.b64decode("".join(bm.group(1).split()))
            else:
                pm = re.search(r"printf -- '([^']*)'", command)
                assert pm, f"unexpected write command: {command[:200]}"
                chunk_bytes = _decode_posix_printf(pm.group(1))

            with dest.open("ab" if is_append else "wb") as fh:
                fh.write(chunk_bytes)
            if tmp_m and "mv -f --" in command:
                dest.replace(target)
            return SimpleNamespace(return_code=0, stdout="", stderr="")

        # 4b. Temp-file cleanup on write error
        if command.startswith("_T=") and "rm -f --" in command and ".forge_tmp_" in command:
            return SimpleNamespace(return_code=0, stdout="", stderr="")

        # 5. Path B: POSIX grep_search
        if "__FORGE_GREP__:" in command:
            bm = re.search(r"^_B=(.+)$", command, re.MULTILINE)
            assert bm
            base_expr = bm.group(1).strip()
            base_raw = shlex.split(base_expr)[0]
            base = self._resolve_shell_expr(base_expr)
            if not base.exists():
                return SimpleNamespace(return_code=0, stdout="__FORGE_GREP__:NOT_FOUND\n", stderr="")
            files_only = '_GFLAGS="-l"' in command
            case_i = '-i"' in command
            fixed = '-F"' in command
            cm = re.search(r"-C (\d+)", command)
            ctx_n = int(cm.group(1)) if cm else 0
            pm = re.search(r"grep \$_GFLAGS -- (.+?) /dev/null", command)
            assert pm
            pattern = shlex.split(pm.group(1))[0]
            nm = re.search(r"-type f -name (.+?) -exec", command)
            name_glob = shlex.split(nm.group(1))[0] if nm else ""
            rx_flags = re.IGNORECASE if case_i else 0
            try:
                rx = re.compile(re.escape(pattern) if fixed else pattern, rx_flags)
            except re.error as exc:
                return SimpleNamespace(
                    return_code=0,
                    stdout="__FORGE_GREP__:OK\n__FORGE_GREP_END__\n",
                    stderr=f"grep: {exc}\n",
                )

            cand_files: list[Path] = []
            if base.is_file():
                cand_files = [base]
            else:
                for root, dirs, files in os.walk(base):
                    dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                    for fname in sorted(files):
                        if name_glob and not fnmatch.fnmatch(fname, name_glob):
                            continue
                        cand_files.append(Path(root) / fname)

            out_lines: list[str] = []
            for fp in cand_files:
                try:
                    raw = fp.read_bytes()
                    if b"\x00" in raw[:4096]:
                        continue
                    lines = raw.decode("utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                rel = fp.relative_to(base).as_posix() if not base.is_file() else base_raw
                shown_path = (
                    f"./{rel}"
                    if base_raw == "."
                    else (f"{base_raw.rstrip('/')}/{rel}" if not base.is_file() else base_raw)
                )
                matched_indices = [i for i, ln in enumerate(lines) if rx.search(ln)]
                if not matched_indices:
                    continue
                if files_only:
                    out_lines.append(shown_path)
                elif ctx_n > 0:
                    emitted: set[int] = set()
                    hit_set = set(matched_indices)
                    for idx in matched_indices:
                        for j in range(max(0, idx - ctx_n), min(len(lines), idx + ctx_n + 1)):
                            if j in emitted:
                                continue
                            emitted.add(j)
                            sep = ":" if j in hit_set else "-"
                            out_lines.append(f"{shown_path}{sep}{j + 1}{sep}{lines[j]}")
                else:
                    for idx in matched_indices:
                        out_lines.append(f"{shown_path}:{idx + 1}:{lines[idx]}")
            return SimpleNamespace(
                return_code=0,
                stdout="__FORGE_GREP__:OK\n" + "\n".join(out_lines) + "\n__FORGE_GREP_END__\n",
                stderr="",
            )

        # 6. Path B: POSIX glob_files
        if "__FORGE_GLOB__:" in command:
            bm = re.search(r"^_B=(.+)$", command, re.MULTILINE)
            assert bm
            base_expr = bm.group(1).strip()
            base_raw = shlex.split(base_expr)[0]
            base = self._resolve_shell_expr(base_expr)
            if not base.exists():
                return SimpleNamespace(return_code=0, stdout="__FORGE_GLOB__:NOT_FOUND\n", stderr="")
            found: list[str] = []
            if base.is_file():
                found.append(base_raw)
            else:
                for root, dirs, files in os.walk(base):
                    dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                    for fname in sorted(files):
                        rel = (Path(root) / fname).relative_to(base).as_posix()
                        found.append(f"./{rel}" if base_raw == "." else f"{base_raw.rstrip('/')}/{rel}")
            return SimpleNamespace(
                return_code=0,
                stdout="__FORGE_GLOB__:OK\n" + "\n".join(found) + "\n__FORGE_GLOB_END__\n",
                stderr="",
            )

        # 7. General run_bash emulation (pure Python, works on Windows without WSL)
        return await self._exec_bash(command, timeout_sec=timeout_sec or 30)

    async def _exec_bash(self, command: str, *, timeout_sec: int = 30) -> SimpleNamespace:
        # Handle inline Python heredoc like `python3 - << 'EOF' ... EOF`
        hm = re.match(
            r"^\s*(python3?|python)\s*(?:-\s*)?<<\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*\n(.*)\n\2\s*$",
            command,
            re.DOTALL,
        )
        if hm:
            py_bin, _, body = hm.group(1), hm.group(2), hm.group(3)
            if not self.has_python:
                return SimpleNamespace(return_code=127, stdout="", stderr=f"sh: 1: {py_bin}: not found\n")
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-",
                cwd=str(self.app_dir),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(self._rewrite_python_code_paths(body).encode("utf-8")),
                timeout=timeout_sec,
            )
            return SimpleNamespace(
                return_code=proc.returncode,
                stdout=self._normalize_output_paths(out_b.decode("utf-8", errors="replace")),
                stderr=self._normalize_output_paths(err_b.decode("utf-8", errors="replace")),
            )

        cwd = self.app_dir
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        last_rc = 0
        clauses = _split_shell_ops(command)

        prev_op = ""
        for clause, next_op in clauses:
            if prev_op == "&&" and last_rc != 0:
                prev_op = next_op
                continue
            if prev_op == "||" and last_rc == 0:
                prev_op = next_op
                continue
            prev_op = next_op

            pipe_segs = _split_pipe(clause)
            stdin_text: str | None = None
            seg_rc = 0
            seg_out = ""
            seg_err = ""
            for seg in pipe_segs:
                seg_rc, seg_out, seg_err, cwd = await self._exec_single(
                    seg, cwd=cwd, stdin_text=stdin_text, timeout_sec=timeout_sec
                )
                stdin_text = seg_out
                if seg_err:
                    stderr_chunks.append(seg_err)
            last_rc = seg_rc
            if seg_out:
                stdout_chunks.append(seg_out)

        return SimpleNamespace(
            return_code=last_rc,
            stdout="".join(stdout_chunks),
            stderr="".join(stderr_chunks),
        )

    async def _exec_single(
        self,
        segment: str,
        *,
        cwd: Path,
        stdin_text: str | None,
        timeout_sec: int,
    ) -> tuple[int, str, str, Path]:
        seg = segment.strip()
        if not seg:
            return 0, "", "", cwd

        # Strip benign fd redirections like `2>&1`, `2>/dev/null`
        seg = re.sub(r"\s+2>&1(?=\s|$)", "", seg)
        seg = re.sub(r"\s+2>/dev/null(?=\s|$)", "", seg)

        try:
            tokens = shlex.split(seg)
        except ValueError as exc:
            return 2, "", f"sh: syntax error: {exc}\n", cwd
        if not tokens:
            return 0, "", "", cwd

        # Handle simple trailing `> file` or `>> file` redirection
        redir_mode: str | None = None
        redir_target: Path | None = None
        if len(tokens) >= 2 and tokens[-2] in (">", ">>"):
            redir_mode = "wb" if tokens[-2] == ">" else "ab"
            redir_target = self._map_virtual_path(tokens[-1], cwd)
            tokens = tokens[:-2]
        if not tokens:
            return 0, "", "", cwd

        cmd = tokens[0]
        args = tokens[1:]

        def _finish(rc: int, out: str, err: str = "", new_cwd: Path = cwd) -> tuple[int, str, str, Path]:
            if redir_target is not None and redir_mode is not None:
                redir_target.parent.mkdir(parents=True, exist_ok=True)
                with redir_target.open(redir_mode) as fh:
                    fh.write(out.encode("utf-8"))
                return rc, "", err, new_cwd
            return rc, out, err, new_cwd

        if cmd == "true":
            return _finish(0, "")
        if cmd == "false":
            return _finish(1, "")
        if cmd == "pwd":
            return _finish(0, self._to_virtual_display(cwd) + "\n")
        if cmd == "cd":
            dest = self._map_virtual_path(args[0] if args else "/app", cwd)
            if not dest.is_dir():
                return _finish(1, "", f"cd: {args[0]}: No such file or directory\n")
            return _finish(0, "", "", dest)
        if cmd == "echo":
            no_nl = bool(args and args[0] == "-n")
            body = " ".join(args[1:] if no_nl else args)
            return _finish(0, body if no_nl else body + "\n")
        if cmd == "command" and len(args) >= 2 and args[0] == "-v":
            target_bin = args[1]
            if target_bin in ("python3", "python"):
                return _finish(0, f"/usr/bin/{target_bin}\n") if self.has_python else _finish(1, "")
            if target_bin in ("ls", "cat", "grep", "find", "mkdir", "mv", "cp", "rm", "head", "tail", "wc"):
                return _finish(0, f"/usr/bin/{target_bin}\n")
            if target_bin == "base64" and self.b64_tool == "base64":
                return _finish(0, "/usr/bin/base64\n")
            return _finish(1, "")
        if cmd == "which":
            target_bin = args[0] if args else ""
            if target_bin in ("python3", "python"):
                return _finish(0, f"/usr/bin/{target_bin}\n") if self.has_python else _finish(1, "")
            return _finish(0, f"/usr/bin/{target_bin}\n") if target_bin else _finish(1, "")
        if cmd == "ls":
            long_fmt = False
            show_all = False
            paths: list[str] = []
            for a in args:
                if a.startswith("-") and a != "-":
                    if "l" in a:
                        long_fmt = True
                    if "a" in a:
                        show_all = True
                else:
                    paths.append(a)
            if not paths:
                paths = ["."]
            lines: list[str] = []
            errs: list[str] = []
            rc = 0
            multi = len(paths) > 1
            for raw_p in paths:
                target = self._map_virtual_path(raw_p, cwd)
                if not target.exists():
                    errs.append(f"ls: cannot access '{raw_p}': No such file or directory\n")
                    rc = 2
                    continue
                if target.is_file():
                    sz = target.stat().st_size
                    disp = raw_p
                    lines.append(f"-rw-r--r-- 1 root root {sz:>6} {disp}" if long_fmt else disp)
                else:
                    if multi:
                        lines.append(f"{raw_p}:")
                    entries = sorted(target.iterdir(), key=lambda p: p.name)
                    for e in entries:
                        if not show_all and e.name.startswith("."):
                            continue
                        if long_fmt:
                            kind_ch = "d" if e.is_dir() else "-"
                            sz = 0 if e.is_dir() else e.stat().st_size
                            lines.append(f"{kind_ch}rw-r--r-- 1 root root {sz:>6} {e.name}")
                        else:
                            lines.append(e.name)
            return _finish(rc, ("\n".join(lines) + "\n") if lines else "", "".join(errs))
        if cmd == "cat":
            if not args:
                return _finish(0, stdin_text or "")
            out_parts: list[str] = []
            err_parts: list[str] = []
            rc = 0
            for raw_p in args:
                if raw_p.startswith("-"):
                    continue
                target = self._map_virtual_path(raw_p, cwd)
                if not target.is_file():
                    err_parts.append(f"cat: {raw_p}: No such file or directory\n")
                    rc = 1
                    continue
                out_parts.append(target.read_text(encoding="utf-8", errors="replace"))
            return _finish(rc, "".join(out_parts), "".join(err_parts))
        if cmd in ("head", "tail"):
            count = 10
            files: list[str] = []
            idx = 0
            while idx < len(args):
                a = args[idx]
                if a == "-n" and idx + 1 < len(args):
                    count = int(args[idx + 1])
                    idx += 2
                    continue
                if re.fullmatch(r"-\d+", a):
                    count = int(a[1:])
                    idx += 1
                    continue
                if a.startswith("-n") and a[2:].isdigit():
                    count = int(a[2:])
                    idx += 1
                    continue
                files.append(a)
                idx += 1
            if not files:
                src_lines = (stdin_text or "").splitlines(True)
                sliced = src_lines[:count] if cmd == "head" else src_lines[-count:]
                return _finish(0, "".join(sliced))
            target = self._map_virtual_path(files[0], cwd)
            if not target.is_file():
                return _finish(1, "", f"{cmd}: {files[0]}: No such file or directory\n")
            src_lines = target.read_text(encoding="utf-8", errors="replace").splitlines(True)
            sliced = src_lines[:count] if cmd == "head" else src_lines[-count:]
            return _finish(0, "".join(sliced))
        if cmd == "wc":
            flags = {a for a in args if a.startswith("-")}
            files = [a for a in args if not a.startswith("-")]
            if not files:
                text = stdin_text or ""
                if "-l" in flags:
                    return _finish(0, f"{len(text.splitlines())}\n")
                if "-c" in flags:
                    return _finish(0, f"{len(text.encode('utf-8'))}\n")
                return _finish(0, f"{len(text.splitlines())} {len(text.split())} {len(text.encode('utf-8'))}\n")
            lines_out: list[str] = []
            for f in files:
                target = self._map_virtual_path(f, cwd)
                if not target.is_file():
                    return _finish(1, "", f"wc: {f}: No such file or directory\n")
                raw_b = target.read_bytes()
                txt = raw_b.decode("utf-8", errors="replace")
                if "-l" in flags:
                    lines_out.append(f"{len(txt.splitlines())} {f}")
                elif "-c" in flags:
                    lines_out.append(f"{len(raw_b)} {f}")
                else:
                    lines_out.append(f"{len(txt.splitlines())} {len(txt.split())} {len(raw_b)} {f}")
            return _finish(0, "\n".join(lines_out) + "\n")
        if cmd == "mkdir":
            for a in args:
                if a.startswith("-"):
                    continue
                self._map_virtual_path(a, cwd).mkdir(parents=True, exist_ok=True)
            return _finish(0, "")
        if cmd == "touch":
            for a in args:
                if a.startswith("-"):
                    continue
                t = self._map_virtual_path(a, cwd)
                t.parent.mkdir(parents=True, exist_ok=True)
                t.touch()
            return _finish(0, "")
        if cmd == "mv":
            paths = [a for a in args if not a.startswith("-")]
            if len(paths) >= 2:
                src = self._map_virtual_path(paths[0], cwd)
                dst = self._map_virtual_path(paths[1], cwd)
                if dst.is_dir():
                    dst = dst / src.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src), str(dst))
                return _finish(0, "")
            return _finish(1, "", "mv: missing operand\n")
        if cmd == "cp":
            paths = [a for a in args if not a.startswith("-")]
            if len(paths) >= 2:
                src = self._map_virtual_path(paths[0], cwd)
                dst = self._map_virtual_path(paths[1], cwd)
                if src.is_dir():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    if dst.is_dir():
                        dst = dst / src.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                return _finish(0, "")
            return _finish(1, "", "cp: missing operand\n")
        if cmd == "rm":
            force = any("f" in a for a in args if a.startswith("-"))
            for a in args:
                if a.startswith("-"):
                    continue
                t = self._map_virtual_path(a, cwd)
                if t.is_dir():
                    shutil.rmtree(t)
                elif t.exists():
                    t.unlink()
                elif not force:
                    return _finish(1, "", f"rm: cannot remove '{a}': No such file or directory\n")
            return _finish(0, "")
        if cmd in ("test", "["):
            t_args = args[:-1] if cmd == "[" and args and args[-1] == "]" else args
            if len(t_args) >= 2:
                op, raw_p = t_args[0], t_args[1]
                t = self._map_virtual_path(raw_p, cwd)
                ok = (
                    t.is_file()
                    if op == "-f"
                    else t.is_dir()
                    if op == "-d"
                    else t.exists()
                    if op in ("-e", "-r")
                    else (t.is_file() and t.stat().st_size > 0)
                    if op == "-s"
                    else False
                )
                return _finish(0 if ok else 1, "")
            return _finish(1, "")
        if cmd == "stat":
            out_lines: list[str] = []
            for a in args:
                if a.startswith("-"):
                    continue
                t = self._map_virtual_path(a, cwd)
                if not t.exists():
                    return _finish(1, "", f"stat: cannot stat '{a}': No such file or directory\n")
                st = t.stat()
                out_lines.append(f"  File: {a}\n  Size: {st.st_size}")
            return _finish(0, "\n".join(out_lines) + "\n")
        if cmd == "find":
            base_raw = args[0] if args and not args[0].startswith("-") else "."
            base = self._map_virtual_path(base_raw, cwd)
            if not base.exists():
                return _finish(1, "", f"find: '{base_raw}': No such file or directory\n")
            name_pat = ""
            only_files = "-type" in args and "f" in args
            if "-name" in args:
                ni = args.index("-name")
                if ni + 1 < len(args):
                    name_pat = args[ni + 1]
            hits: list[str] = []
            for root, dirs, files in os.walk(base):
                dirs[:] = sorted(dirs)
                if not only_files:
                    for d in dirs:
                        if not name_pat or fnmatch.fnmatch(d, name_pat):
                            hits.append(self._to_virtual_display(Path(root) / d))
                for f in sorted(files):
                    if not name_pat or fnmatch.fnmatch(f, name_pat):
                        hits.append(self._to_virtual_display(Path(root) / f))
            return _finish(0, ("\n".join(hits) + "\n") if hits else "")
        if cmd == "grep":
            case_i = False
            fixed = False
            show_num = False
            files_only = False
            recursive = False
            pos: list[str] = []
            for a in args:
                if a.startswith("-") and a != "-":
                    if "i" in a:
                        case_i = True
                    if "F" in a:
                        fixed = True
                    if "n" in a:
                        show_num = True
                    if "l" in a:
                        files_only = True
                    if "r" in a or "R" in a:
                        recursive = True
                else:
                    pos.append(a)
            if not pos:
                return _finish(2, "", "grep: missing pattern\n")
            pat = pos[0]
            targets = pos[1:]
            rx = re.compile(re.escape(pat) if fixed else pat, re.IGNORECASE if case_i else 0)
            if not targets and stdin_text is not None:
                matched = [
                    f"{i + 1}:{ln}" if show_num else ln
                    for i, ln in enumerate(stdin_text.splitlines())
                    if rx.search(ln)
                ]
                return _finish(0 if matched else 1, ("\n".join(matched) + "\n") if matched else "")
            file_list: list[tuple[str, Path]] = []
            for raw_t in targets:
                tp = self._map_virtual_path(raw_t, cwd)
                if tp.is_dir() and recursive:
                    for root, _, files in os.walk(tp):
                        for f in sorted(files):
                            fp = Path(root) / f
                            file_list.append((self._to_virtual_display(fp), fp))
                elif tp.is_file():
                    file_list.append((raw_t, tp))
            out_lines: list[str] = []
            for disp, fp in file_list:
                txt = fp.read_text(encoding="utf-8", errors="replace")
                for idx, ln in enumerate(txt.splitlines(), start=1):
                    if rx.search(ln):
                        if files_only:
                            out_lines.append(disp)
                            break
                        prefix = f"{disp}:" if len(file_list) > 1 or recursive else ""
                        num = f"{idx}:" if show_num else ""
                        out_lines.append(f"{prefix}{num}{ln}")
            return _finish(0 if out_lines else 1, ("\n".join(out_lines) + "\n") if out_lines else "")
        if cmd == "base64":
            decode = "-d" in args or "--decode" in args
            files = [a for a in args if not a.startswith("-")]
            raw_b = (
                self._map_virtual_path(files[0], cwd).read_bytes()
                if files
                else (stdin_text or "").encode("utf-8")
            )
            if decode:
                return _finish(0, base64.b64decode(raw_b).decode("utf-8", errors="replace"))
            return _finish(0, base64.b64encode(raw_b).decode("ascii") + "\n")
        if cmd in ("sh", "bash") and len(args) >= 2 and args[0] == "-c":
            sub = await self._exec_bash(args[1], timeout_sec=timeout_sec)
            return _finish(sub.return_code, sub.stdout, sub.stderr)
        if cmd in ("python3", "python"):
            if not self.has_python:
                return _finish(127, "", f"sh: 1: {cmd}: not found\n")
            py_args: list[str] = []
            i = 0
            while i < len(args):
                a = args[i]
                if a == "-c" and i + 1 < len(args):
                    py_args.extend(["-c", self._rewrite_python_code_paths(args[i + 1])])
                    i += 2
                    continue
                if a.startswith("/app") or a.startswith("/tmp"):
                    py_args.append(str(self._map_virtual_path(a, cwd)))
                else:
                    py_args.append(a)
                i += 1
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                *py_args,
                cwd=str(cwd),
                stdin=asyncio.subprocess.PIPE if stdin_text is not None else None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(stdin_text.encode("utf-8") if stdin_text is not None else None),
                timeout=timeout_sec,
            )
            return _finish(
                proc.returncode,
                self._normalize_output_paths(out_b.decode("utf-8", errors="replace")),
                self._normalize_output_paths(err_b.decode("utf-8", errors="replace")),
            )

        return _finish(127, "", f"sh: 1: {cmd}: not found\n")


# ---------------------------------------------------------------------------
# Test 1: Remote FS zero false hooks + container secrets unblocked + KV-Cache
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_harbor_01_remote_fs_zero_false_hooks_and_container_secrets(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real cloud API run inside virtual `/app` container with `.key`/`.pem` + `.py` deliverables."""
    _guard_target(live_llm_config)

    # First verify SecurityPolicyHook(allow_container_secrets=True) STILL denies catastrophic commands
    # and host deny_data_dirs access while allowing container `.key`/`.pem` paths.
    host_data_dir = tmp_path / "host_forge_data"
    host_data_dir.mkdir(parents=True, exist_ok=True)
    sec_hook = SecurityPolicyHook(
        require_approval_for_edits=False,
        permission_mode="turbo",
        deny_data_dirs=(host_data_dir,),
        allow_container_secrets=True,
    )
    assert sec_hook.evaluate("run_bash", {"command": "rm -rf /"}).action == HookAction.DENY
    assert (
        sec_hook.evaluate("read_file", {"path": str(host_data_dir / ".secret.key")}).action
        == HookAction.DENY
    )
    assert (
        sec_hook.evaluate(
            "write_file",
            {"path": str(host_data_dir / "llm_config.json"), "content": "{}"},
        ).action
        == HookAction.DENY
    )
    assert (
        sec_hook.evaluate(
            "run_bash", {"command": f"cat {host_data_dir.as_posix()}/forge.db"}
        ).action
        == HookAction.DENY
    )
    assert (
        sec_hook.evaluate("write_file", {"path": "/app/ssl/server.key", "content": "k"}).action
        == HookAction.ALLOW
    )
    assert (
        sec_hook.evaluate("read_file", {"path": "/app/ssl/server.pem"}).action == HookAction.ALLOW
    )
    assert (
        sec_hook.evaluate("run_bash", {"command": "ls -la /app/ssl/server.key"}).action
        == HookAction.ALLOW
    )

    env = _LiveFakeContainer(tmp_path / "container_t1", has_python=True)
    assert env.app_dir != Path("/app").resolve(), "Fake container dir must not be host /app"
    logs_dir = tmp_path / "logs_t1"
    ctx = SimpleNamespace(
        n_input_tokens=0,
        n_output_tokens=0,
        n_cache_tokens=0,
        cost_usd=0.0,
        metadata={},
    )
    agent = ForgeAgentHarborAgent(
        logs_dir=logs_dir,
        model_name=live_llm_config.model,
        max_steps=12,
        dotenv_path=str(tmp_path / "nonexistent.env"),
        extra_env=_live_extra_env(live_llm_config),
    )

    await asyncio.wait_for(agent.setup(env), timeout=30.0)
    instruction = (
        "Complete these exact steps inside `/app`:\n"
        "1. Use `write_file` to create `/app/ssl/server.key` containing:\n"
        "   -----BEGIN PRIVATE KEY-----\n"
        "   TEST_KEY_PAYLOAD_01\n"
        "   -----END PRIVATE KEY-----\n"
        "2. Use `write_file` to create `/app/ssl/server.pem` containing:\n"
        "   -----BEGIN CERTIFICATE-----\n"
        "   TEST_CERT_PAYLOAD_01\n"
        "   -----END CERTIFICATE-----\n"
        "3. Use `write_file` to create `/app/helper.py` containing a valid Python function "
        "`def add(a: int, b: int) -> int:` returning `a + b`.\n"
        "4. Use `run_bash` to verify the files exist and work, specifically referencing "
        "`/app/ssl/server.key` (for example `ls -la /app/ssl/server.key /app/ssl/server.pem` "
        "and `python3 -c \"import sys; sys.path.insert(0, '/app'); import helper; assert helper.add(2, 3) == 5; print('VERIFY_OK')\"`).\n"
        "5. Conclude with a concise summary."
    )
    await asyncio.wait_for(agent.run(instruction, env, ctx), timeout=180.0)

    summary = json.loads((logs_dir / "forge_summary.json").read_text(encoding="utf-8"))
    traces: list[dict[str, Any]] = json.loads(
        (logs_dir / "forge_traces.json").read_text(encoding="utf-8")
    )

    assert summary["status"] == "completed", f"Unexpected summary: {summary}"
    assert summary["model"] == live_llm_config.model

    # Zero host-side PostToolUse hook error traces (no false diagnostics:ast NOT_FOUND / escapes workspace!)
    hook_errors = [t for t in traces if t.get("kind") == "hook" and t.get("status") == "error"]
    assert hook_errors == [], f"Expected 0 hook error traces, got: {hook_errors}"

    # Zero denied tool traces (allow_container_secrets=True unblocked .key / .pem in tools & bash)
    denied_tools = [t for t in traces if t.get("kind") == "tool" and t.get("status") == "denied"]
    assert denied_tools == [], f"Expected 0 denied tool traces, got: {denied_tools}"

    # Verify container files exist with expected contents
    key_path = env.app_dir / "ssl" / "server.key"
    pem_path = env.app_dir / "ssl" / "server.pem"
    helper_path = env.app_dir / "helper.py"
    assert key_path.is_file(), "server.key was not created"
    assert pem_path.is_file(), "server.pem was not created"
    assert helper_path.is_file(), "helper.py was not created"
    assert "BEGIN PRIVATE KEY" in key_path.read_text(encoding="utf-8")
    assert "BEGIN CERTIFICATE" in pem_path.read_text(encoding="utf-8")
    helper_src = helper_path.read_text(encoding="utf-8")
    assert "def add" in helper_src
    compile(helper_src, str(helper_path), "exec")

    # Verify run_bash was actually executed successfully and referenced /app/ssl/server.key
    bash_ok = [
        t
        for t in traces
        if t.get("kind") == "tool" and t.get("name") == "run_bash" and t.get("status") == "ok"
    ]
    assert bash_ok, f"Expected at least one successful run_bash trace, traces={traces}"
    assert any(
        "server.key" in str(((t.get("metadata") or {}).get("arguments") or {}).get("command") or "")
        for t in bash_ok
    ), f"Expected run_bash verification command referencing server.key, got: {bash_ok}"

    # Verify Step 2+ LLM traces all keep KV-Cache static prefix stable
    llm_traces = [t for t in traces if t.get("kind") == "llm"]
    step2_plus = [t for t in llm_traces if int(t.get("step") or 0) >= 2]
    assert step2_plus, f"Expected >= 2 LLM steps, got {len(llm_traces)}"
    for tr in step2_plus:
        md = tr.get("metadata") or {}
        assert md.get("cache_reason") == "stable", (
            f"KV-Cache busted on step {tr.get('step')}: {md.get('cache_reason')} ({md.get('cache_explanation')})"
        )


# ---------------------------------------------------------------------------
# Test 2: Minimal no-Python container POSIX fallback + >150KB chunked write
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_harbor_02_no_python_container_posix_fallback_and_large_write(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real cloud API run inside a Python-less container + >150KB chunked write (<100KB/exec)."""
    _guard_target(live_llm_config)

    env = _LiveFakeContainer(tmp_path / "container_t2", has_python=False, b64_tool="base64")
    (env.app_dir / "buggy.py").write_text(
        "def multiply(a, b):\n"
        "    # BUG_MARKER_TARGET: should multiply, not add\n"
        "    return a + b\n",
        encoding="utf-8",
        newline="\n",
    )
    (env.app_dir / "readme.txt").write_text(
        "Minimal container without Python.\n", encoding="utf-8", newline="\n"
    )

    logs_dir = tmp_path / "logs_t2"
    ctx = SimpleNamespace(
        n_input_tokens=0,
        n_output_tokens=0,
        n_cache_tokens=0,
        cost_usd=0.0,
        metadata={},
    )
    agent = ForgeAgentHarborAgent(
        logs_dir=logs_dir,
        model_name=live_llm_config.model,
        max_steps=14,
        dotenv_path=str(tmp_path / "nonexistent.env"),
        extra_env=_live_extra_env(live_llm_config),
    )

    instruction = (
        "This minimal container has NO Python installed (do not call python3/python via run_bash). "
        "Perform ALL five file-tool operations inside `/app`:\n"
        "1. Call `glob_files` with pattern `*.py` and path `/app`.\n"
        "2. Call `grep_search` with pattern `BUG_MARKER_TARGET` and path `/app`.\n"
        "3. Call `read_file` on `/app/buggy.py`.\n"
        "4. Call `edit_file` on `/app/buggy.py` to fix the bug so `multiply(a, b)` returns `a * b`.\n"
        "5. Call `write_file` to create `/app/result.txt` containing `FIXED_OK`.\n"
        "Then summarize what you did."
    )
    await asyncio.wait_for(agent.run(instruction, env, ctx), timeout=180.0)

    summary = json.loads((logs_dir / "forge_summary.json").read_text(encoding="utf-8"))
    traces: list[dict[str, Any]] = json.loads(
        (logs_dir / "forge_traces.json").read_text(encoding="utf-8")
    )

    assert summary["status"] == "completed", f"Unexpected summary: {summary}"
    tool_traces = [t for t in traces if t.get("kind") == "tool"]
    required_tools = {"glob_files", "grep_search", "read_file", "edit_file", "write_file"}
    ok_tools = {t["name"] for t in tool_traces if t.get("status") == "ok"}
    assert required_tools.issubset(ok_tools), (
        f"Missing successful file tools: {required_tools - ok_tools}; traces={tool_traces}"
    )

    # Zero errors on any of the 5 file tools & zero python3: not found anywhere in traces
    file_tool_errors = [
        t for t in tool_traces if t.get("name") in required_tools and t.get("status") != "ok"
    ]
    assert file_tool_errors == [], f"Unexpected file tool errors: {file_tool_errors}"
    traces_blob = json.dumps(traces, ensure_ascii=False).lower()
    assert "python3: not found" not in traces_blob
    assert "python: not found" not in traces_blob
    # Pure Path B POSIX fallback: Path A python heredoc must never be invoked after capability probe
    assert not any("<<'__FORGE_EOF__'" in c for c in env.commands)

    # Verify files on disk
    buggy_fixed = (env.app_dir / "buggy.py").read_text(encoding="utf-8")
    assert "return a * b" in buggy_fixed, f"buggy.py not fixed: {buggy_fixed!r}"
    assert "return a + b" not in buggy_fixed
    result_text = (env.app_dir / "result.txt").read_text(encoding="utf-8")
    assert "FIXED_OK" in result_text

    # Large (>150 KB) write via _make_file_handler must stay <100 KB per env.exec command
    large_env = _LiveFakeContainer(tmp_path / "container_t2_large", has_python=False, b64_tool="base64")
    large_sb = HarborExecSandbox(large_env)
    large_content = "".join(f"row-{i:05d}: " + ("A" * 90) + "\n" for i in range(1700))
    assert len(large_content.encode("utf-8")) > 150_000
    w_res = await _make_file_handler(large_env, "write_file", sandbox=large_sb)(
        {"path": "/app/big/payload_150k.txt", "content": large_content},
        None,
    )
    assert not w_res.is_error, f"Large write failed: {w_res.output}"
    assert (large_env.app_dir / "big" / "payload_150k.txt").read_bytes() == large_content.encode("utf-8")
    max_cmd_bytes = max(len(c.encode("utf-8")) for c in large_env.commands)
    assert max_cmd_bytes < 100_000, f"Single env.exec command exceeded 100KB ({max_cmd_bytes} bytes)"


# ---------------------------------------------------------------------------
# Test 3: Cache-aware budget + step_budget_nudge + CancelledError re-raise
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_harbor_03_cache_aware_budget_step_nudge_and_cancel_reraise(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real cloud API verification of step_budget_nudge, cache-aware budget, and cancellation propagation."""
    _guard_target(live_llm_config)

    # --- Test A: Multi-step AgentHarness (max_steps=6, budget_counts_cached_tokens=False) ---
    repo = tmp_path / "chain_repo"
    (repo / "clues" / "b7").mkdir(parents=True)
    (repo / "clues" / "z4").mkdir(parents=True)
    (repo / "clues" / "step1.txt").write_text(
        "NEXT_PATH=clues/b7/hop2.txt\nPART1=FORGE\n", encoding="utf-8"
    )
    (repo / "clues" / "b7" / "hop2.txt").write_text(
        "NEXT_PATH=clues/z4/hop3.txt\nPART2=CACHE\n", encoding="utf-8"
    )
    (repo / "clues" / "z4" / "hop3.txt").write_text(
        "PART3=OK77\nNow call write_file to write `FORGE-CACHE-OK77` to `answer.txt` and conclude.\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "t3_state" / "session.db")
    session = store.create_session(
        workspace=str(repo),
        title="live-t3-step-nudge",
        sandbox_mode="local",
        provider="openai",
        model=live_llm_config.model,
    )
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        cfg = make_live_settings(
            live_llm_config,
            store.db_path,
            forge_auto_compact_threshold=True,
            forge_permission_mode="turbo",
            forge_max_steps=6,
            forge_max_token_budget=0,
        )
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=LocalSandbox(repo),
            store=store,
            approvals=ApprovalManager(store=store),
            require_approval_for_edits=False,
            permission_mode="turbo",
            enable_skills=False,
            enable_explorer=False,
            enable_worker_subagent=False,
            include_todo_tool=False,
            enable_episodic_memory=False,
            use_personal_context=False,
            use_user_permissions=False,
            use_user_post_hooks=False,
            max_steps=6,
            budget_counts_cached_tokens=False,
            session_id=session["id"],
        )
        # Keep only read_file & write_file so the LLM follows the 3-hop pointer chain strictly step-by-step
        for tname in list(harness.tools.list_names()):
            if tname not in {"read_file", "write_file"}:
                harness.tools.unregister(tname)

        chain_prompt = (
            "Follow the sequential clue chain starting at `clues/step1.txt`. "
            "Call `read_file` on `clues/step1.txt`, follow each `NEXT_PATH` one file at a time, "
            "write the final combined token to `answer.txt` with `write_file`, and then give a short final reply."
        )
        res1 = await asyncio.wait_for(
            harness.run(
                session["id"],
                chain_prompt,
                inline_approval_resolver=_auto_approve,
            ),
            timeout=180.0,
        )
        assert res1.status == "completed", f"Chain run did not complete: {res1}"
        assert res1.steps >= 4, f"Expected >= 4 steps to trigger step_budget_nudge, got {res1.steps}"
        assert (repo / "answer.txt").read_text(encoding="utf-8").strip() == "FORGE-CACHE-OK77"

        run1_traces = [t for t in store.get_traces(session["id"]) if t.get("run_id") == res1.run_id]
        nudge_traces = [
            t for t in run1_traces if t.get("kind") == "guard" and t.get("name") == "step_budget_nudge"
        ]
        assert len(nudge_traces) == 1, f"Expected step_budget_nudge to fire exactly once, got {nudge_traces}"
        nudge_step = int(nudge_traces[0]["step"])
        assert nudge_step == 3, f"Expected nudge at step 3 (wrap_up_step=4 for max_steps=6), got step {nudge_step}"

        # Following LLM step(s) MUST still have cache_reason == "stable" (static prefix 0 bust)
        post_nudge_llms = [
            t for t in run1_traces if t.get("kind") == "llm" and int(t.get("step") or 0) > nudge_step
        ]
        assert post_nudge_llms, "Expected at least one LLM call after step_budget_nudge"
        for tr in post_nudge_llms:
            md = tr.get("metadata") or {}
            assert md.get("cache_reason") == "stable", (
                f"step_budget_nudge busted KV-Cache on step {tr.get('step')}: {md.get('cache_reason')}"
            )

        # Verify cache-aware budget check on the same warm session using real cloud API:
        # 1) When effective_tokens < max_token_budget < raw total_tokens, run MUST complete (no false halt).
        run1_llms = [t for t in run1_traces if t.get("kind") == "llm"]
        last_prompt_tok = int(run1_llms[-1]["prompt_tokens"])
        last_cached_tok = int((run1_llms[-1].get("metadata") or {}).get("cached_tokens") or 0)
        assert res1.cached_tokens > 0 and last_cached_tok > 0, (
            f"Expected real cloud KV-Cache hit on multi-step run (prompt={last_prompt_tok}, cached={last_cached_tok})"
        )
        # Pick a budget strictly below raw prompt_tokens, yet comfortably above uncached + tiny reply
        harness.max_token_budget = max(200, int(last_prompt_tok * 0.85))
        res_warm = await asyncio.wait_for(
            harness.run(
                session["id"],
                "Reply with ONLY the word READY. Do not call any tools.",
                inline_approval_resolver=_auto_approve,
            ),
            timeout=180.0,
        )
        warm_eff = max(0, res_warm.prompt_tokens - res_warm.cached_tokens) + res_warm.completion_tokens
        assert res_warm.total_tokens > harness.max_token_budget, (
            f"Expected raw total_tokens ({res_warm.total_tokens}) > budget ({harness.max_token_budget})"
        )
        assert warm_eff < harness.max_token_budget, (
            f"Expected effective_tokens ({warm_eff}) < budget ({harness.max_token_budget}); "
            f"prompt={res_warm.prompt_tokens}, cached={res_warm.cached_tokens}, comp={res_warm.completion_tokens}"
        )
        assert res_warm.status == "completed", (
            f"Cache-aware budget falsely halted! eff={warm_eff}, raw={res_warm.total_tokens}, "
            f"budget={harness.max_token_budget}, status={res_warm.status}"
        )

        # 2) When effective_tokens >= max_token_budget, budget_guardrail halts using effective_tokens.
        harness.max_token_budget = 1
        res_halt = await asyncio.wait_for(
            harness.run(
                session["id"],
                "Reply OK.",
                inline_approval_resolver=_auto_approve,
            ),
            timeout=180.0,
        )
        assert res_halt.status == "budget_exceeded", f"Expected budget_exceeded, got {res_halt}"
        halt_traces = [
            t
            for t in store.get_traces(session["id"])
            if t.get("run_id") == res_halt.run_id
            and t.get("kind") == "guard"
            and t.get("name") == "budget_guardrail"
        ]
        assert len(halt_traces) == 1, f"Missing budget_guardrail trace: {halt_traces}"
        guard_md = halt_traces[0].get("metadata") or {}
        expected_eff = max(0, res_halt.prompt_tokens - res_halt.cached_tokens) + res_halt.completion_tokens
        assert guard_md["budget_counts_cached_tokens"] is False
        assert guard_md["effective_tokens"] == expected_eff
        assert guard_md["total_tokens"] == res_halt.total_tokens
        assert guard_md["cached_tokens"] == res_halt.cached_tokens
        if res_halt.cached_tokens > 0:
            assert guard_md["effective_tokens"] < guard_md["total_tokens"]
    finally:
        await llm.aclose()

    # --- Test B: Real ForgeAgentHarborAgent.run() cancellation propagation & usage recovery ---
    cancel_env = _LiveFakeContainer(tmp_path / "container_t3_cancel", has_python=True)
    cancel_logs = tmp_path / "logs_t3_cancel"
    cancel_ctx = SimpleNamespace(
        n_input_tokens=0,
        n_output_tokens=0,
        n_cache_tokens=0,
        cost_usd=0.0,
        metadata={},
    )
    cancel_agent = ForgeAgentHarborAgent(
        logs_dir=cancel_logs,
        model_name=live_llm_config.model,
        max_steps=8,
        dotenv_path=str(tmp_path / "nonexistent.env"),
        extra_env=_live_extra_env(live_llm_config),
    )

    # Trap the very first container exec (occurs right AFTER Step 1's real cloud LLM call persists its trace)
    cancel_env.trap_next_exec = True
    run_task = asyncio.create_task(
        cancel_agent.run(
            "Use `run_bash` to execute `ls -la /app` and report the listing.",
            cancel_env,
            cancel_ctx,
        )
    )
    try:
        await asyncio.wait_for(cancel_env.trapped_event.wait(), timeout=150.0)
        run_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(run_task, timeout=30.0)
    finally:
        if not run_task.done():
            run_task.cancel()
            try:
                await run_task
            except BaseException:
                pass

    cancel_summary = json.loads((cancel_logs / "forge_summary.json").read_text(encoding="utf-8"))
    cancel_traces: list[dict[str, Any]] = json.loads(
        (cancel_logs / "forge_traces.json").read_text(encoding="utf-8")
    )
    assert cancel_summary["status"] == "timeout_or_cancelled", f"Got summary: {cancel_summary}"
    assert cancel_summary.get("final_answer") != "Run cancelled by user."
    assert int(cancel_summary["steps"]) >= 1
    assert int(cancel_summary["total_tokens"]) > 0
    assert int(cancel_summary["prompt_tokens"]) > 0
    assert int(cancel_summary["completion_tokens"]) > 0
    assert any(t.get("kind") == "llm" for t in cancel_traces)
    assert any(t.get("name") == "run_cancelled" for t in cancel_traces)
    assert cancel_ctx.n_input_tokens == cancel_summary["prompt_tokens"] > 0
    assert cancel_ctx.n_output_tokens == cancel_summary["completion_tokens"] > 0
    assert cancel_ctx.metadata["status"] == "timeout_or_cancelled"
    assert cancel_ctx.metadata["steps"] >= 1
    assert cancel_ctx.metadata["total_tokens"] == cancel_summary["total_tokens"] > 0


# ---------------------------------------------------------------------------
# Test 4: summarize_harbor_run.main() with real live artifacts + edge cases
# ---------------------------------------------------------------------------


def _write_task_toml(
    tasks_dir: Path,
    name: str,
    *,
    category: str = "system-administration",
    difficulty: str = "medium",
    timeout_sec: int = 900,
) -> None:
    d = tasks_dir / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "task.toml").write_text(
        f'[metadata]\ncategory = "{category}"\ndifficulty = "{difficulty}"\n'
        f"[agent]\ntimeout_sec = {timeout_sec}\n",
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_live_harbor_04_summarize_harbor_run_with_live_artifacts(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Summarize a Harbor job combining real live run artifacts, custom model, missing trial, and swallowed timeout."""
    _guard_target(live_llm_config)

    # 1. Generate real `forge_summary.json` & `forge_traces.json` via real cloud API run
    env = _LiveFakeContainer(tmp_path / "container_t4", has_python=True)
    live_logs = tmp_path / "live_trial_logs"
    live_ctx = SimpleNamespace(
        n_input_tokens=0,
        n_output_tokens=0,
        n_cache_tokens=0,
        cost_usd=0.0,
        metadata={},
    )
    agent = ForgeAgentHarborAgent(
        logs_dir=live_logs,
        model_name=live_llm_config.model,
        max_steps=8,
        dotenv_path=str(tmp_path / "nonexistent.env"),
        extra_env=_live_extra_env(live_llm_config),
    )
    await asyncio.wait_for(
        agent.run(
            "Use `write_file` to create `/app/live_check.txt` with content `HARBOR_LIVE_OK` and conclude.",
            env,
            live_ctx,
        ),
        timeout=180.0,
    )
    live_summary = json.loads((live_logs / "forge_summary.json").read_text(encoding="utf-8"))
    live_traces = json.loads((live_logs / "forge_traces.json").read_text(encoding="utf-8"))
    assert live_summary["status"] == "completed"
    assert live_summary["model"] == live_llm_config.model
    assert (env.app_dir / "live_check.txt").read_text(encoding="utf-8").strip() == "HARBOR_LIVE_OK"

    # 2. Assemble Harbor job_dir + tasks_dir with:
    #    - a-custom-model-task (model="custom-eval-model-x" — sorts first so auto-detection must preserve it!)
    #    - b-live-real-task (copied real forge_summary.json + forge_traces.json from deepseek-v4.1-flash-1214)
    #    - c-swallowed-timeout-pass (reward=1.0, exception_info=None, status="cancelled", 900s elapsed)
    #    - d-missing-trial (present in tasks_dir, NO result.json in job_dir)
    tasks_dir = tmp_path / "tasks"
    _write_task_toml(tasks_dir, "a-custom-model-task", category="coding", difficulty="easy", timeout_sec=600)
    _write_task_toml(tasks_dir, "b-live-real-task", category="file-operations", difficulty="easy", timeout_sec=600)
    _write_task_toml(tasks_dir, "c-swallowed-timeout-pass", category="debugging", difficulty="hard", timeout_sec=900)
    _write_task_toml(tasks_dir, "d-missing-trial", category="security", difficulty="medium", timeout_sec=900)

    job_dir = tmp_path / "job_combined"
    job_dir.mkdir(parents=True)

    # Trial A: custom-eval-model-x
    ta = job_dir / "a-custom-model-task__1"
    (ta / "agent").mkdir(parents=True)
    (ta / "verifier").mkdir(parents=True)
    (ta / "result.json").write_text(
        json.dumps(
            {
                "config": {
                    "task": {"name": "terminal-bench/a-custom-model-task"},
                    "agent": {"model_name": "custom-eval-model-x"},
                },
                "verifier_result": {"rewards": {"reward": 1.0}},
                "exception_info": None,
                "agent_execution": {
                    "started_at": "2026-12-29T01:00:00Z",
                    "finished_at": "2026-12-29T01:00:45Z",
                },
            }
        ),
        encoding="utf-8",
    )
    (ta / "agent" / "forge_summary.json").write_text(
        json.dumps(
            {
                "model": "custom-eval-model-x",
                "status": "completed",
                "steps": 4,
                "total_tokens": 12000,
                "prompt_tokens": 10000,
                "completion_tokens": 2000,
                "cached_tokens": 7000,
                "cache_prompt_tokens": 10000,
                "estimated_cost_usd": 0.02,
            }
        ),
        encoding="utf-8",
    )
    (ta / "agent" / "forge_traces.json").write_text(json.dumps([]), encoding="utf-8")

    # Trial B: real live artifacts from deepseek-v4.1-flash-1214
    tb = job_dir / "b-live-real-task__1"
    (tb / "agent").mkdir(parents=True)
    (tb / "verifier").mkdir(parents=True)
    (tb / "result.json").write_text(
        json.dumps(
            {
                "config": {
                    "task": {"name": "terminal-bench/b-live-real-task"},
                    "agent": {"model_name": live_llm_config.model},
                },
                "verifier_result": {"rewards": {"reward": 1.0}},
                "exception_info": None,
                "agent_execution": {
                    "started_at": "2026-12-29T01:01:00Z",
                    "finished_at": "2026-12-29T01:01:20Z",
                },
            }
        ),
        encoding="utf-8",
    )
    shutil.copy2(live_logs / "forge_summary.json", tb / "agent" / "forge_summary.json")
    shutil.copy2(live_logs / "forge_traces.json", tb / "agent" / "forge_traces.json")

    # Trial C: swallowed-timeout pass
    tc = job_dir / "c-swallowed-timeout-pass__1"
    (tc / "agent").mkdir(parents=True)
    (tc / "verifier").mkdir(parents=True)
    (tc / "result.json").write_text(
        json.dumps(
            {
                "config": {
                    "task": {"name": "terminal-bench/c-swallowed-timeout-pass"},
                    "agent": {"model_name": "custom-eval-model-x"},
                },
                "verifier_result": {"rewards": {"reward": 1.0}},
                "exception_info": None,
                "agent_execution": {
                    "started_at": "2026-12-29T01:02:00Z",
                    "finished_at": "2026-12-29T01:17:00Z",
                },
            }
        ),
        encoding="utf-8",
    )
    (tc / "agent" / "forge_summary.json").write_text(
        json.dumps(
            {
                "model": "custom-eval-model-x",
                "status": "cancelled",
                "steps": 18,
                "total_tokens": 105000,
                "prompt_tokens": 100000,
                "completion_tokens": 5000,
                "cached_tokens": 88000,
                "cache_prompt_tokens": 100000,
                "estimated_cost_usd": 0.05,
            }
        ),
        encoding="utf-8",
    )
    (tc / "agent" / "forge_traces.json").write_text(json.dumps([]), encoding="utf-8")

    # Trial D: missing trial directory exists with NO result.json
    (job_dir / "d-missing-trial__1").mkdir(parents=True)

    out_json = tmp_path / "combined_summary.json"
    out_md = tmp_path / "combined_report.md"
    summarize_main(
        [
            "--job-dir",
            str(job_dir),
            "--tasks-dir",
            str(tasks_dir),
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ]
    )

    rep = json.loads(out_json.read_text(encoding="utf-8"))
    md = out_md.read_text(encoding="utf-8")

    # 1. Detected custom model preserved (never overwritten with hardcoded deepseek-v4.1-flash-1214)
    assert rep["model"] == "custom-eval-model-x"
    assert "`custom-eval-model-x`" in md
    assert "deepseek-v4.1-flash-1214" not in md

    # 2. Strict denominator includes missing trial with failure_class == "missing_trial_result"
    assert rep["n_total"] == 4
    assert rep["n_passed"] == 3
    assert rep["pass_rate"] == round(3 / 4, 4)
    assert rep["n_missing_trials"] == 1
    assert rep["failure_breakdown"]["missing_trial_result"] == 1
    by_task = {o["task"]: o for o in rep["outcomes"]}
    assert by_task["d-missing-trial"]["failure_class"] == "missing_trial_result"
    assert by_task["d-missing-trial"]["passed"] is False
    assert by_task["d-missing-trial"]["exception_type"] == "MissingTrialResult"

    # 3. Exact n_agent_timeouts, total_uncached_prompt_tokens, total_effective_tokens, PASS (timeout)
    live_prompt = int(live_summary["prompt_tokens"])
    live_cached = int(live_summary["cached_tokens"])
    live_completion = int(live_summary["completion_tokens"])
    live_uncached = max(0, live_prompt - live_cached)
    live_effective = live_uncached + live_completion

    expected_uncached = (10000 - 7000) + live_uncached + (100000 - 88000)
    expected_effective = ((10000 - 7000) + 2000) + live_effective + ((100000 - 88000) + 5000)

    assert rep["n_agent_timeouts"] == 1
    assert by_task["c-swallowed-timeout-pass"]["agent_timed_out"] is True
    assert by_task["b-live-real-task"]["tool_calls"] == sum(
        1 for t in live_traces if t.get("kind") in {"tool", "mcp"}
    )
    assert by_task["b-live-real-task"]["uncached_prompt_tokens"] == live_uncached
    assert by_task["b-live-real-task"]["effective_tokens"] == live_effective
    assert rep["total_uncached_prompt_tokens"] == expected_uncached
    assert rep["total_effective_tokens"] == expected_effective
    assert "PASS (timeout)" in md
    assert f"{expected_uncached:,}" in md
    assert f"{expected_effective:,}" in md

    # Also verify a single-live-trial job auto-detects the real cloud model cleanly
    live_only_job = tmp_path / "job_live_only"
    shutil.copytree(tb, live_only_job / "b-live-real-task__1")
    live_only_tasks = tmp_path / "tasks_live_only"
    _write_task_toml(live_only_tasks, "b-live-real-task", category="file-operations", difficulty="easy")
    out_json_live = tmp_path / "live_only_summary.json"
    out_md_live = tmp_path / "live_only_report.md"
    summarize_main(
        [
            "--job-dir",
            str(live_only_job),
            "--tasks-dir",
            str(live_only_tasks),
            "--out-json",
            str(out_json_live),
            "--out-md",
            str(out_md_live),
        ]
    )
    live_rep = json.loads(out_json_live.read_text(encoding="utf-8"))
    assert live_rep["model"] == live_llm_config.model
    assert live_rep["n_total"] == 1
    assert live_rep["n_passed"] == 1
    assert live_rep["total_effective_tokens"] == live_effective
