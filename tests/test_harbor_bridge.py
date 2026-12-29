"""Unit tests for the Harbor <-> ForgeAgent bridge (no LLM or Docker required)."""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import json
import os
import re
import shlex
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import forge_agent
import integrations.harbor_bridge.forge_harbor_agent as bridge_mod
from integrations.harbor_bridge.forge_harbor_agent import (
    ForgeAgentHarborAgent,
    HarborExecSandbox,
    _SKIP_DIRS,
    _make_file_handler,
    _py_command,
)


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


class _FakeContainer:
    """Simulates Harbor BaseEnvironment.exec without invoking bash/WSL on Windows."""

    def __init__(
        self,
        workdir: Path,
        *,
        has_python: bool = True,
        b64_tool: str = "base64",
    ) -> None:
        self.workdir = workdir
        self.has_python = has_python
        self.b64_tool = b64_tool
        self.commands: list[str] = []

    def _resolve_target(self, expr: str) -> Path:
        raw = expr.strip()
        if raw.startswith('"$HOME"/'):
            raw = shlex.split(raw[len('"$HOME"/') :])[0]
            return self.workdir / raw
        if raw == '"$HOME"':
            return self.workdir
        parts = shlex.split(raw)
        p = Path(parts[0])
        return p if p.is_absolute() else (self.workdir / p)

    async def exec(self, command: str, timeout_sec: int | None = None, **kwargs: Any):
        self.commands.append(command)

        if "SLEEP_FOREVER" in command:
            await asyncio.sleep(60)

        if "RETURN_RC_124" in command:
            return SimpleNamespace(return_code=124, stdout="", stderr="")
        if "RETURN_STDERR_TIMEOUT" in command:
            return SimpleNamespace(return_code=1, stdout="", stderr="Command timed out after 30s")
        if "RETURN_SILENT_TIMEOUT" in command:
            await asyncio.sleep(1.02)
            return SimpleNamespace(return_code=1, stdout="", stderr="")
        if "RETURN_FAST_FAIL" in command:
            return SimpleNamespace(return_code=1, stdout="", stderr="syntax error")
        if "RAISE_CUSTOM_TIMEOUT" in command:
            class HarborExecTimeoutError(RuntimeError):
                pass
            raise HarborExecTimeoutError("exec exceeded deadline")
        if "RAISE_MSG_TIMED_OUT" in command:
            raise RuntimeError("container command timed out")
        if "RAISE_ASYNCIO_TIMEOUT" in command:
            raise asyncio.TimeoutError()
        if "RAISE_CANCELLED" in command:
            raise asyncio.CancelledError()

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
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-",
                cwd=str(self.workdir),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out, err = await asyncio.wait_for(
                proc.communicate(script.encode("utf-8")), timeout=timeout_sec or 30
            )
            return SimpleNamespace(
                return_code=proc.returncode,
                stdout=out.decode("utf-8", errors="replace"),
                stderr=err.decode("utf-8", errors="replace"),
            )

        # 3. Path B: POSIX read_file / dir listing
        if "__FORGE_RF__:" in command:
            m = re.search(r"^_T=(.+)$", command, re.MULTILINE)
            assert m, f"missing _T in read command: {command[:200]}"
            target = self._resolve_target(m.group(1))
            cwd_str = self.workdir.as_posix()
            if not target.exists():
                return SimpleNamespace(return_code=0, stdout="__FORGE_RF__:NOT_FOUND\n", stderr="")
            if target.is_dir():
                rows = []
                for child in target.iterdir():
                    rows.append(("D:" if child.is_dir() else "F:") + child.name)
                return SimpleNamespace(
                    return_code=0,
                    stdout=f"__FORGE_RF__:DIR:{cwd_str}\n" + "\n".join(rows) + "\n__FORGE_RF_END__\n",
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
                    stdout=f"__FORGE_RF__:B64:{cwd_str}\n{b64}\n__FORGE_RF_END__\n",
                    stderr="",
                )
            return SimpleNamespace(
                return_code=0,
                stdout=f"__FORGE_RF__:RAW:{cwd_str}\n{raw.decode('utf-8', errors='replace')}\n__FORGE_RF_END__\n",
                stderr="",
            )

        # 4. Path B / chunked write_file (base64 heredoc, printf fallback, empty file, cleanup)
        if command.startswith("set -e\n_T="):
            m = re.search(r"^_T=(.+)$", command, re.MULTILINE)
            assert m
            target = self._resolve_target(m.group(1))
            if ': > "$_T"' in command:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"")
                return SimpleNamespace(return_code=0, stdout="", stderr="")

            tmp_m = re.search(r'\$\{_T\}\.forge_tmp_([0-9a-f]+)', command)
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

            mode = "ab" if is_append else "wb"
            with dest.open(mode) as fh:
                fh.write(chunk_bytes)
            if tmp_m and "mv -f --" in command:
                dest.replace(target)
            return SimpleNamespace(return_code=0, stdout="", stderr="")

        # 5. Path B: POSIX grep_search
        if "__FORGE_GREP__:" in command:
            bm = re.search(r"^_B=(.+)$", command, re.MULTILINE)
            assert bm
            base_expr = bm.group(1).strip()
            base_raw = shlex.split(base_expr)[0]
            base = self._resolve_target(base_expr)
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
            rx = re.compile(re.escape(pattern) if fixed else pattern, rx_flags)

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
                shown_path = f"./{rel}" if base_raw == "." else f"{base_raw.rstrip('/')}/{rel}" if not base.is_file() else base_raw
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
            base = self._resolve_target(base_expr)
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

        return SimpleNamespace(
            return_code=0,
            stdout="\n".join(p.name for p in self.workdir.iterdir()),
            stderr="",
        )


@pytest.mark.asyncio
async def test_sandbox_and_file_tools_roundtrip_with_python() -> None:
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        (ws / "src").mkdir()
        (ws / "src" / "a.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
        (ws / "node_modules").mkdir()
        (ws / "node_modules" / "junk.py").write_text("secret_token_xyz\n", encoding="utf-8")
        env = _FakeContainer(ws, has_python=True)
        sb = HarborExecSandbox(env)

        assert HarborExecSandbox.remote_filesystem is True
        assert getattr(sb, "remote_filesystem", False) is True

        res = await sb.run_command("ls", timeout=10)
        assert res.exit_code == 0 and "src" in res.stdout and not res.timed_out

        # Path A command shape: stdin heredoc, no CLI argv payload, no || python double-exec
        py_cmd = _py_command("print(1)", {"op": "read_file", "path": "a.py"})
        assert "<<'__FORGE_EOF__'" in py_cmd
        assert "|| python " not in py_cmd
        assert "sys.argv" not in py_cmd

        # read_file (file + directory + out-of-range start_line)
        r = await _make_file_handler(env, "read_file", sandbox=sb)({"path": "src/a.py"}, None)
        assert not r.is_error and "def hello" in r.output and "src/a.py" in r.output.replace("\\", "/")
        r_dir = await _make_file_handler(env, "read_file", sandbox=sb)({"path": "."}, None)
        assert not r_dir.is_error and "src/" in r_dir.output
        r_oob = await _make_file_handler(env, "read_file", sandbox=sb)(
            {"path": "src/a.py", "start_line": 99}, None
        )
        assert not r_oob.is_error and "only 2 lines" in r_oob.output

        # write_file (nested dirs + spaces in path)
        w = await _make_file_handler(env, "write_file", sandbox=sb)(
            {"path": "out/nested dir/b '1'.txt", "content": "hello\nbridge\n"}, None
        )
        assert not w.is_error
        assert (ws / "out" / "nested dir" / "b '1'.txt").read_text(encoding="utf-8") == "hello\nbridge\n"

        # edit_file non-unique protection & replacement
        e_ok = await _make_file_handler(env, "edit_file", sandbox=sb)(
            {"path": "out/nested dir/b '1'.txt", "old_text": "hello", "new_text": "hi", "replace_all": True},
            None,
        )
        assert not e_ok.is_error
        assert (ws / "out" / "nested dir" / "b '1'.txt").read_text(encoding="utf-8").startswith("hi")

        (ws / "dup.txt").write_text("x = 1\nx = 1\n", encoding="utf-8")
        e_dup = await _make_file_handler(env, "edit_file", sandbox=sb)(
            {"path": "dup.txt", "old_text": "x = 1", "new_text": "y = 2"}, None
        )
        assert e_dup.is_error and "2 times" in e_dup.output
        assert (ws / "dup.txt").read_text(encoding="utf-8") == "x = 1\nx = 1\n"

        # multi_edit atomic failure & success
        m_bad = await _make_file_handler(env, "multi_edit", sandbox=sb)(
            {"path": "src/a.py", "edits": [{"old_text": "hello", "new_text": "hi"}, {"old_text": "NOPE", "new_text": "x"}]},
            None,
        )
        assert m_bad.is_error and (ws / "src" / "a.py").read_text(encoding="utf-8") == "def hello():\n    return 'world'\n"
        m_ok = await _make_file_handler(env, "multi_edit", sandbox=sb)(
            {"path": "src/a.py", "edits": [{"old_text": "return 'world'", "new_text": "return 'harbor'"}]},
            None,
        )
        assert not m_ok.is_error and "harbor" in (ws / "src" / "a.py").read_text(encoding="utf-8")

        # grep_search skips node_modules and supports files_only
        g = await _make_file_handler(env, "grep_search", sandbox=sb)({"pattern": "harbor", "path": "."}, None)
        assert not g.is_error and "a.py:2:" in g.output
        g2 = await _make_file_handler(env, "grep_search", sandbox=sb)(
            {"pattern": "secret_token_xyz", "path": "."}, None
        )
        assert not g2.is_error and "No matches" in g2.output
        g3 = await _make_file_handler(env, "grep_search", sandbox=sb)(
            {"pattern": "harbor", "path": ".", "files_only": True}, None
        )
        assert not g3.is_error and "Matched 1 files" in g3.output and "src/a.py" in g3.output

        # glob_files skips node_modules
        gl = await _make_file_handler(env, "glob_files", sandbox=sb)({"pattern": "**/*.py", "path": "."}, None)
        assert not gl.is_error and "a.py" in gl.output and "node_modules" not in gl.output


@pytest.mark.asyncio
async def test_no_python_container_posix_fallback_all_tools() -> None:
    """Containers without python3/python must still execute all 6 file tools cleanly."""
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        (ws / "src").mkdir()
        (ws / "src" / "app.go").write_text("package main\n\nfunc Hello() string { return \"world\" }\n", encoding="utf-8")
        (ws / "node_modules").mkdir()
        (ws / "node_modules" / "skip.go").write_text("secret_token_xyz\n", encoding="utf-8")

        env = _FakeContainer(ws, has_python=False, b64_tool="base64")
        sb = HarborExecSandbox(env)

        # read_file (file + dir)
        rf = await _make_file_handler(env, "read_file", sandbox=sb)({"path": "src/app.go"}, None)
        assert not rf.is_error and "func Hello" in rf.output and "    3|" in rf.output
        rd = await _make_file_handler(env, "read_file", sandbox=sb)({"path": "."}, None)
        assert not rd.is_error and "src/" in rd.output

        # write_file with spaces and special chars
        wf = await _make_file_handler(env, "write_file", sandbox=sb)(
            {"path": "sub dir/note 'a'.txt", "content": "alpha\nbeta\nalpha\n"}, None
        )
        assert not wf.is_error
        assert (ws / "sub dir" / "note 'a'.txt").read_text(encoding="utf-8") == "alpha\nbeta\nalpha\n"

        # edit_file duplicate rejection & replace_all
        ed_dup = await _make_file_handler(env, "edit_file", sandbox=sb)(
            {"path": "sub dir/note 'a'.txt", "old_text": "alpha", "new_text": "ALPHA"}, None
        )
        assert ed_dup.is_error and "2 times" in ed_dup.output
        ed_all = await _make_file_handler(env, "edit_file", sandbox=sb)(
            {"path": "sub dir/note 'a'.txt", "old_text": "alpha", "new_text": "ALPHA", "replace_all": True},
            None,
        )
        assert not ed_all.is_error
        assert (ws / "sub dir" / "note 'a'.txt").read_text(encoding="utf-8") == "ALPHA\nbeta\nALPHA\n"

        # multi_edit atomic failure & success
        me_bad = await _make_file_handler(env, "multi_edit", sandbox=sb)(
            {
                "path": "src/app.go",
                "edits": [
                    {"old_text": "Hello", "new_text": "Hi"},
                    {"old_text": "MISSING", "new_text": "X"},
                ],
            },
            None,
        )
        assert me_bad.is_error and "Hello" in (ws / "src" / "app.go").read_text(encoding="utf-8")
        me_ok = await _make_file_handler(env, "multi_edit", sandbox=sb)(
            {
                "path": "src/app.go",
                "edits": [{"old_text": '"world"', "new_text": '"posix"'}],
            },
            None,
        )
        assert not me_ok.is_error and '"posix"' in (ws / "src" / "app.go").read_text(encoding="utf-8")

        # grep_search (normal, case_insensitive, files_only, skips node_modules)
        gs = await _make_file_handler(env, "grep_search", sandbox=sb)(
            {"pattern": "POSIX", "path": ".", "case_insensitive": True, "fixed_strings": True}, None
        )
        assert not gs.is_error and "src/app.go:3:" in gs.output
        gs_skip = await _make_file_handler(env, "grep_search", sandbox=sb)(
            {"pattern": "secret_token_xyz", "path": "."}, None
        )
        assert not gs_skip.is_error and "No matches" in gs_skip.output
        gs_fo = await _make_file_handler(env, "grep_search", sandbox=sb)(
            {"pattern": "posix", "path": ".", "files_only": True}, None
        )
        assert not gs_fo.is_error and "Matched 1 files" in gs_fo.output and "src/app.go" in gs_fo.output

        # glob_files with ** support and skipping node_modules
        gl = await _make_file_handler(env, "glob_files", sandbox=sb)({"pattern": "**/*.go", "path": "."}, None)
        assert not gl.is_error and "src/app.go" in gl.output and "node_modules" not in gl.output

        # After the single capability probe, no command should attempt python heredoc execution
        assert not any("<<'__FORGE_EOF__'" in cmd for cmd in env.commands)


@pytest.mark.asyncio
async def test_large_file_over_150kb_avoids_arg_max_and_printf_fallback() -> None:
    """Writing >150KB must chunk commands well below 128KB MAX_ARG_STRLEN (both base64 and printf)."""
    large_text = "".join(f"line {i:05d}: " + ("x" * 90) + "\n" for i in range(1800))
    assert len(large_text.encode("utf-8")) > 180_000

    # 1. With Python container: large write still chunks below 128KB
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        env = _FakeContainer(ws, has_python=True, b64_tool="base64")
        sb = HarborExecSandbox(env)
        res = await _make_file_handler(env, "write_file", sandbox=sb)(
            {"path": "big/output.txt", "content": large_text}, None
        )
        assert not res.is_error
        assert (ws / "big" / "output.txt").read_text(encoding="utf-8") == large_text
        assert all(len(c.encode("utf-8")) < 100_000 for c in env.commands)

    # 2. Without Python AND without base64/openssl: pure POSIX printf fallback
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        env = _FakeContainer(ws, has_python=False, b64_tool="")
        sb = HarborExecSandbox(env)
        tricky = "hello 100% 'quoted' \\backslash\\ \tutf8=你好\n" * 600
        res = await _make_file_handler(env, "write_file", sandbox=sb)(
            {"path": "bare/tricky.txt", "content": tricky}, None
        )
        assert not res.is_error
        assert (ws / "bare" / "tricky.txt").read_text(encoding="utf-8") == tricky
        assert all(len(c.encode("utf-8")) < 100_000 for c in env.commands)


@pytest.mark.asyncio
async def test_timeout_normalization_all_cases() -> None:
    with tempfile.TemporaryDirectory() as td:
        env = _FakeContainer(Path(td))
        sb = HarborExecSandbox(env)

        r1 = await sb.run_command("RETURN_RC_124", timeout=5)
        assert r1.exit_code == 124 and r1.timed_out is True and "[command timed out after 5s]" in r1.stderr

        r2 = await sb.run_command("RETURN_STDERR_TIMEOUT", timeout=5)
        assert r2.exit_code == 124 and r2.timed_out is True

        r3 = await sb.run_command("RETURN_SILENT_TIMEOUT", timeout=1)
        assert r3.exit_code == 124 and r3.timed_out is True and "[command timed out after 1s]" in r3.stderr

        r4 = await sb.run_command("RETURN_FAST_FAIL", timeout=5)
        assert r4.exit_code == 1 and r4.timed_out is False

        r5 = await sb.run_command("RAISE_CUSTOM_TIMEOUT", timeout=5)
        assert r5.exit_code == 124 and r5.timed_out is True

        r6 = await sb.run_command("RAISE_MSG_TIMED_OUT", timeout=5)
        assert r6.exit_code == 124 and r6.timed_out is True

        r7 = await sb.run_command("RAISE_ASYNCIO_TIMEOUT", timeout=5)
        assert r7.exit_code == 124 and r7.timed_out is True and "[command timed out after 5s]" in r7.stderr

        with pytest.raises(asyncio.CancelledError):
            await sb.run_command("RAISE_CANCELLED", timeout=5)


def test_agent_contract_defaults_version_and_dotenv_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as td:
        logs = Path(td) / "logs"

        # Default configuration & dynamic version
        agent = ForgeAgentHarborAgent(logs_dir=logs, max_steps="99")
        assert agent.name() == "forge-agent"
        assert agent.version() == f"{forge_agent.__version__}-harbor"
        assert agent.max_steps == 99
        assert agent.max_token_budget == 0
        assert agent.compact_threshold_tokens == 0
        assert agent.permission_mode == "turbo"
        assert agent.enable_skills is False
        assert agent.enable_explorer is False
        assert agent.include_todo_tool is False
        assert agent.allow_web_fetch is False
        assert callable(agent.setup) and callable(agent.run)
        for t in agent._default_file_tools():
            assert t is not None and t.to_openai_schema()["type"] == "function"

        # Boolean string parsing from Harbor --ak flags
        ab = ForgeAgentHarborAgent(
            logs_dir=logs,
            enable_skills="true",
            enable_explorer="1",
            include_todo_tool="yes",
            allow_web_fetch="false",
            permission_mode="auto",
            max_token_budget="250000",
        )
        assert ab.enable_skills is True
        assert ab.enable_explorer is True
        assert ab.include_todo_tool is True
        assert ab.allow_web_fetch is False
        assert ab.permission_mode == "auto"
        assert ab.max_token_budget == 250_000

        # dotenv_path precedence: explicit -> FORGE_DOTENV_PATH -> repo/.env -> /root/forge-agent/.env
        monkeypatch.setenv("FORGE_DOTENV_PATH", "/env/from_var/.env")
        a_env = ForgeAgentHarborAgent(logs_dir=logs)
        assert a_env.dotenv_path == "/env/from_var/.env"
        a_exp = ForgeAgentHarborAgent(logs_dir=logs, dotenv_path="/explicit/.env")
        assert a_exp.dotenv_path == "/explicit/.env"

        # _build_settings keeps dynamic auto compact enabled when compact_threshold_tokens == 0
        env_file = Path(td) / "test.env"
        env_file.write_text("FORGE_COMPACT_THRESHOLD_TOKENS=64000\n", encoding="utf-8")
        a_dyn = ForgeAgentHarborAgent(logs_dir=logs, dotenv_path=str(env_file))
        settings = a_dyn._build_settings("deepseek-v4.1-flash-1214")
        assert "forge_compact_threshold_tokens" not in settings.model_fields_set
        assert "forge_auto_compact_threshold" in settings.model_fields_set


@pytest.mark.asyncio
async def test_cancelled_error_propagates_and_recovers_usage(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cancellation must re-raise CancelledError to Harbor while persisting summary/traces/context."""
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td) / "ws"
        ws.mkdir()
        logs = Path(td) / "logs"
        env = _FakeContainer(ws)
        captured_assemble: dict[str, Any] = {}

        class _FakeTools:
            def __init__(self) -> None:
                self._tools: dict[str, Any] = {
                    "run_bash": object(),
                    "web_fetch": object(),
                    "repo_map": object(),
                }

            def list_names(self) -> list[str]:
                return list(self._tools.keys())

            def unregister(self, name: str) -> None:
                self._tools.pop(name, None)

            def register(self, tool: Any) -> None:
                self._tools[tool.name] = tool

        class _FakeHarness:
            def __init__(self, store: Any) -> None:
                self.tools = _FakeTools()
                self._store = store

            async def run(self, *, session_id: str, reraise_cancelled: bool = False, **kwargs: Any):
                assert reraise_cancelled is True
                self._store.add_trace(
                    session_id=session_id,
                    run_id="run_1",
                    step=1,
                    kind="llm",
                    name="complete",
                    status="ok",
                    prompt_tokens=1200,
                    completion_tokens=300,
                    metadata={"cached_tokens": 600, "cache_reported": True, "cost_usd": 0.0125},
                )
                self._store.add_trace(
                    session_id=session_id,
                    run_id="run_1",
                    step=1,
                    kind="tool",
                    name="run_bash",
                    status="ok",
                )
                raise asyncio.CancelledError("Harbor timeout")

        def _fake_assemble_harness(**kwargs: Any):
            captured_assemble.update(kwargs)
            return _FakeHarness(kwargs["store"]), None

        class _FakeLLM:
            async def aclose(self) -> None:
                return None

        def _fake_build_role_clients(self: Any, **kwargs: Any) -> tuple[dict[str, Any], list[Any]]:
            inst = _FakeLLM()
            return {"main": inst}, [inst]

        monkeypatch.setattr(bridge_mod, "assemble_harness", _fake_assemble_harness)
        monkeypatch.setattr(
            bridge_mod.RuntimeLLMConfig,
            "build_role_clients",
            _fake_build_role_clients,
        )

        ctx = SimpleNamespace(
            n_input_tokens=0,
            n_output_tokens=0,
            n_cache_tokens=0,
            cost_usd=0.0,
            metadata={},
        )
        agent = ForgeAgentHarborAgent(logs_dir=logs, model_name="openai/test-model")
        with pytest.raises(asyncio.CancelledError):
            await agent.run("solve task", env, ctx)

        # Verify harness assembly parameters
        assert captured_assemble["permission_mode"] == "turbo"
        assert captured_assemble["compact_threshold_tokens"] is None
        assert captured_assemble["allow_container_secrets"] is True
        assert captured_assemble["reraise_cancelled"] is True
        assert captured_assemble["budget_counts_cached_tokens"] is False
        assert getattr(captured_assemble["sandbox"], "remote_filesystem", False) is True

        # Verify summary, traces, and Harbor context populated even after cancellation
        summary = json.loads((logs / "forge_summary.json").read_text(encoding="utf-8"))
        traces = json.loads((logs / "forge_traces.json").read_text(encoding="utf-8"))
        assert summary["status"] == "timeout_or_cancelled"
        assert summary["steps"] == 1
        assert summary["prompt_tokens"] == 1200
        assert summary["completion_tokens"] == 300
        assert summary["cached_tokens"] == 600
        assert summary["total_tokens"] == 1500
        assert summary["estimated_cost_usd"] == 0.0125
        assert summary["tool_calls"] == 1
        assert len(traces) == 2
        assert ctx.n_input_tokens == 1200
        assert ctx.n_output_tokens == 300
        assert ctx.n_cache_tokens == 600
        assert ctx.cost_usd == 0.0125
        assert ctx.metadata["status"] == "timeout_or_cancelled"
