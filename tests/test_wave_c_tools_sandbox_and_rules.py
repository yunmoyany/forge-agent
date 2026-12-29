"""Wave C regression tests covering file editing/patch & CRLF, permissions/hooks,
PostToolUse injection & apply_patch, local/Docker sandbox & process manager,
StuckDetector cycles/decay, and dot-dir/glob/rule-provenance/modes fail-closed (E1-E7).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.permissions import derive_permission_rule, rule_matches
from forge_agent.core.post_hooks import (
    CustomPostHook,
    PostHookStore,
    PostToolHookRunner,
    _substitute_hook_path,
)
from forge_agent.core.rule_provenance import (
    RuleResolution,
    RuleSourceEntry,
    _extract_prompt_paths,
    verify_rules_in_messages,
)
from forge_agent.core.rules import (
    ScopedRule,
    match_posix_glob,
    parse_rule_markdown,
    strip_dot_slash,
)
from forge_agent.core.stuck import StuckDetector
from forge_agent.sandbox.base import CommandResult
from forge_agent.sandbox.docker_sandbox import DockerSandbox
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.tools.builtin import (
    _apply_patch,
    _edit_file,
    _git_inspect,
    _glob_files,
    _multi_edit,
    _parse_unified_diff,
)
from forge_agent.tools.process_manager import BackgroundProcessManager
from forge_agent.tools.registry import ToolContext


def _ctx(ws: Path) -> ToolContext:
    return ToolContext(workspace_root=ws, sandbox=LocalSandbox(ws), session_id="s_wave_c", run_id="r_wave_c")


# ---------------------------------------------------------------------------
# E1: apply_patch 4 bug fixes + local CRLF preservation in edit_file/multi_edit
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_e1_apply_patch_fixes_and_local_eol_preservation(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)

    # 1. Pure 0-context insertion `@@ -2,0 +3,1 @@` inserts AFTER line 2 (index 2), not before line 2
    f_ins = tmp_path / "ins.txt"
    f_ins.write_bytes(b"line1\nline2\nline3\n")
    patch_ins = "--- a/ins.txt\n+++ b/ins.txt\n@@ -2,0 +3,1 @@\n+inserted\n"
    r_ins = await _apply_patch({"patch": patch_ins}, ctx)
    assert not r_ins.is_error
    assert f_ins.read_bytes() == b"line1\nline2\ninserted\nline3\n"

    # 2. `--- /dev/null` must refuse to overwrite an existing file
    r_over = await _apply_patch(
        {"patch": "--- /dev/null\n+++ b/ins.txt\n@@ -0,0 +1,1 @@\n+clobbered\n"},
        ctx,
    )
    assert r_over.is_error
    assert "already exists" in r_over.output
    assert f_ins.read_bytes() == b"line1\nline2\ninserted\nline3\n"

    # 3. Multiple patch sections targeting the SAME file fold sequentially (neither overwrites the other)
    f_dup = tmp_path / "dup.py"
    f_dup.write_bytes(b"a = 1\nb = 2\nc = 3\n")
    patch_dup = (
        "--- a/dup.py\n+++ b/dup.py\n@@ -1,1 +1,1 @@\n-a = 1\n+a = 10\n"
        "--- a/dup.py\n+++ b/dup.py\n@@ -3,1 +3,1 @@\n-c = 3\n+c = 30\n"
    )
    r_dup = await _apply_patch({"patch": patch_dup}, ctx)
    assert not r_dup.is_error
    assert f_dup.read_bytes() == b"a = 10\nb = 2\nc = 30\n"

    # 4. Hunk with overstated rem_old stops cleanly at next file's `--- / +++` header
    truncated_multi = (
        "--- a/first.py\n+++ b/first.py\n@@ -1,5 +1,5 @@\n-old1\n+new1\n"
        "--- a/second.py\n+++ b/second.py\n@@ -1,1 +1,1 @@\n-x\n+y\n"
    )
    parsed = _parse_unified_diff(truncated_multi)
    assert len(parsed) == 2
    assert parsed[0]["new_path"] == "first.py"
    assert parsed[1]["new_path"] == "second.py"

    # 5. edit_file exact match inserting multi-line LF into a CRLF file preserves CRLF locally
    f_crlf = tmp_path / "win.py"
    f_crlf.write_bytes(b"x = 1\r\ny = 2\r\nz = 3\r\n")
    r_e1 = await _edit_file({"path": "win.py", "old_text": "y = 2", "new_text": "y = 20\nw = 25"}, ctx)
    assert not r_e1.is_error
    assert f_crlf.read_bytes() == b"x = 1\r\ny = 20\r\nw = 25\r\nz = 3\r\n"

    # 6. edit_file fuzzy match on mostly-LF file with one stray CRLF does NOT convert untouched LF lines to CRLF
    f_mix = tmp_path / "mix.py"
    f_mix.write_bytes(b"a = 1\nb = 2\nc = 3\nd = 4\r\ne = 5\n")
    r_e2 = await _edit_file({"path": "mix.py", "old_text": "b = 2  \nc = 3", "new_text": "b = 20\nc = 30"}, ctx)
    assert not r_e2.is_error
    assert f_mix.read_bytes() == b"a = 1\nb = 20\nc = 30\nd = 4\r\ne = 5\n"

    # 7. multi_edit preserves CRLF locally on exact match
    r_me = await _multi_edit(
        {
            "path": "win.py",
            "edits": [
                {"old_text": "x = 1", "new_text": "x = 10\nx2 = 11"},
                {"old_text": "z = 3", "new_text": "z = 30"},
            ],
        },
        ctx,
    )
    assert not r_me.is_error
    assert f_crlf.read_bytes() == b"x = 10\r\nx2 = 11\r\ny = 20\r\nw = 25\r\nz = 30\r\n"


# ---------------------------------------------------------------------------
# E2: plan_only blocks mutating MCP & process_kill; git --output; auto inline;
#     permissions .exe / word-boundary / case-insensitive Windows matching
# ---------------------------------------------------------------------------
def test_e2_plan_only_git_flags_auto_inline_and_permissions_boundaries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan_hook = SecurityPolicyHook(
        plan_only=True,
        read_only_tools={"read_file", "mcp__docs__search"},
        is_windows=False,
    )
    assert plan_hook.evaluate("mcp__docs__search", {"q": "x"}).action == HookAction.ALLOW
    assert plan_hook.evaluate("mcp__db__drop_table", {"table": "users"}).action == HookAction.DENY
    assert plan_hook.evaluate("process_kill", {"process_id": "bg_1"}).action == HookAction.DENY
    assert plan_hook.evaluate("run_bash", {"command": "git diff --output=pwn.txt"}).action == HookAction.DENY
    assert plan_hook.evaluate("run_bash", {"command": "git diff --ext-diff"}).action == HookAction.DENY

    auto_hook = SecurityPolicyHook(permission_mode="auto", is_windows=False)
    assert auto_hook.evaluate("run_bash", {"command": "git diff --output=pwn.txt"}).action == HookAction.REQUIRE_APPROVAL
    assert auto_hook.evaluate("run_bash", {"command": "python -c 'print(1)'"}).action == HookAction.REQUIRE_APPROVAL
    assert auto_hook.evaluate("run_bash", {"command": "python.exe -c 'print(1)'"}).action == HookAction.REQUIRE_APPROVAL
    assert auto_hook.evaluate("run_bash", {"command": "node -e 'process.exit(0)'"}).action == HookAction.REQUIRE_APPROVAL
    assert auto_hook.evaluate("run_bash", {"command": "pwsh -Command Get-ChildItem"}).action == HookAction.REQUIRE_APPROVAL
    # Normal pytest still auto-allowed
    assert auto_hook.evaluate("run_bash", {"command": "python -m pytest -q"}).action == HookAction.ALLOW

    # derive_permission_rule must never append `*` to inline interpreter execution
    inline_rule = derive_permission_rule("run_bash", {"command": "python.exe -c 'import os'"})
    assert not inline_rule.endswith("*")
    assert inline_rule == "run_bash:python.exe -c 'import os'"

    # Word-boundary `*` prevents `pytest*` from matching `pytest_evil`
    assert rule_matches("run_bash:pytest*", "run_bash", {"command": "pytest -q"}) is True
    assert rule_matches("run_bash:pytest*", "run_bash", {"command": "pytest.exe -q"}) is True
    assert rule_matches("run_bash:pytest*", "run_bash", {"command": "pytest_evil"}) is False

    # Windows case-insensitive `run_bash` deny matching (`DEL` matches `del *`)
    monkeypatch.setattr(os, "name", "nt")
    assert rule_matches("run_bash:del *", "run_bash", {"command": "DEL secret.txt"}, mode="deny") is True


# ---------------------------------------------------------------------------
# E3: PostToolUse `{path}` anti-injection, apply_patch hook, malformed JSON, `*`
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_e3_post_hooks_anti_injection_apply_patch_malformed_json_and_star_matcher(
    tmp_path: Path,
) -> None:
    # 1. Double-quoted placeholder `"{path}"` does not double-quote or allow breakout
    posix_cmd = _substitute_hook_path('ruff check "{path}"', "src/a; id", is_windows=False)
    assert posix_cmd == "ruff check 'src/a; id'"
    with pytest.raises(ValueError, match="Unsafe shell metacharacter"):
        _substitute_hook_path('ruff check "{path}"', "a & calc.exe", is_windows=True)

    # 2. `matcher="*"` matches any tool
    star_hook = CustomPostHook(id="h1", name="all", matcher="*", command="echo ok")
    assert star_hook.matches("write_file") is True
    assert star_hook.matches("apply_patch") is True

    # 3. Malformed `timeout: null` in hooks.json never crashes load()
    hooks_file = tmp_path / ".forge" / "hooks.json"
    hooks_file.parent.mkdir(parents=True, exist_ok=True)
    hooks_file.write_text(
        json.dumps(
            {
                "post_tool_use": [
                    {"id": "bad_t", "name": "null-timeout", "matcher": "*", "command": "echo {path}", "timeout": None},
                    {"id": "str_t", "name": "str-timeout", "matcher": "apply_patch", "command": "check {path}", "timeout": "oops"},
                ]
            }
        ),
        encoding="utf-8",
    )
    store = PostHookStore(hooks_file)
    loaded = store.load()
    assert len(loaded) == 2
    assert loaded[0].timeout == 15 and loaded[1].timeout == 15

    # 4. apply_patch triggers custom hooks for every modified path in the patch
    seen_cmds: list[str] = []

    class _FakeSandbox:
        mode = "docker"  # POSIX dialect regardless of host OS
        workspace_root = tmp_path

        async def run_command(self, command: str, timeout: int = 15, on_output: Any = None) -> CommandResult:
            seen_cmds.append(command)
            return CommandResult(exit_code=0, stdout="ok", stderr="", timed_out=False, duration_ms=1)

    runner = PostToolHookRunner(hook_store=store, enable_builtin_syntax=False, enable_static_diagnostics=False)
    patch_txt = "--- a/one.py\n+++ b/one.py\n@@ -1 +1 @@\n-a\n+b\n--- a/two.py\n+++ b/two.py\n@@ -1 +1 @@\n-c\n+d\n"
    res = await runner.run(
        tool_name="apply_patch",
        arguments={"patch": patch_txt},
        is_error=False,
        workspace_root=tmp_path,
        sandbox=_FakeSandbox(),  # type: ignore[arg-type]
    )
    assert len(res) == 4  # 2 hooks x 2 files
    assert any("one.py" in c for c in seen_cmds)
    assert any("two.py" in c for c in seen_cmds)


# ---------------------------------------------------------------------------
# E4: ProcessManager incremental UTF-8 + _git_inspect cancellation kill
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_e4_process_manager_utf8_incremental_and_git_inspect_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Multi-byte UTF-8 CJK output spanning >8192 bytes decodes cleanly without U+FFFD
    mgr = BackgroundProcessManager()
    cmd = f'"{sys.executable}" -c "print(\'中\' * 3500)"'
    mp = await mgr.start(command=cmd, cwd=tmp_path, run_id="r_utf8", initial_wait_sec=0.5)
    for _ in range(20):
        if not mp.running:
            break
        await asyncio.sleep(0.1)
    await asyncio.sleep(0.1)
    _, out = mgr.read_output(mp.id, tail_lines=100)
    await mgr.kill(mp.id)
    assert "\ufffd" not in out
    assert out.count("中") == 3500

    # 2. _git_inspect kills subprocess when cancelled
    killed = {"flag": False}

    class _SlowProc:
        returncode = None
        stdout = None
        stderr = None

        def kill(self) -> None:
            killed["flag"] = True
            self.returncode = -9

        async def wait(self) -> int:
            return -9

    async def _fake_exec(*args: Any, **kwargs: Any) -> _SlowProc:
        return _SlowProc()

    async def _slow_read(*args: Any, **kwargs: Any) -> tuple[bytes, bool]:
        await asyncio.sleep(10)
        return b"", False

    import forge_agent.tools.builtin as builtin_mod

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)
    monkeypatch.setattr(builtin_mod, "_read_bounded_stream", _slow_read)

    task = asyncio.create_task(_git_inspect({"action": "status"}, _ctx(tmp_path)))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert killed["flag"] is True


# ---------------------------------------------------------------------------
# E5: DockerSandbox name uniqueness, exit 124 timeout, dead container recovery
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_e5_docker_sandbox_name_hash_timeout_124_and_dead_container_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Long session IDs sharing a 40-char prefix get distinct container names
    prefix = "sess_" + "a" * 38
    sb1 = DockerSandbox(tmp_path, persistent=True, session_id=f"{prefix}-111111")
    sb2 = DockerSandbox(tmp_path, persistent=True, session_id=f"{prefix}-222222")
    assert sb1.container_name != sb2.container_name
    assert len(sb1.container_name) <= 55

    # 2. In-container `timeout` exit 124 reports timed_out=True
    class _FakeProc:
        def __init__(self, rc: int, out: bytes = b"", err: bytes = b"") -> None:
            self.returncode = rc
            self._out = out
            self._err = err
            self.stdout = asyncio.StreamReader()
            self.stderr = asyncio.StreamReader()
            if out:
                self.stdout.feed_data(out)
            self.stdout.feed_eof()
            if err:
                self.stderr.feed_data(err)
            self.stderr.feed_eof()

        async def wait(self) -> int:
            return self.returncode

        async def communicate(self) -> tuple[bytes, bytes]:
            return self._out, self._err

        def kill(self) -> None:
            pass

    sb = DockerSandbox(tmp_path, persistent=True, session_id="t124")
    sb._started = True
    monkeypatch.setattr(asyncio, "create_subprocess_exec", lambda *a, **kw: asyncio.sleep(0, result=_FakeProc(124)))
    res_124 = await sb.run_command("sleep 10", timeout=1)
    assert res_124.timed_out is True
    assert res_124.exit_code == 124

    # 3. Dead persistent container ("is not running") resets `_started` and auto-recovers once
    calls: list[list[str]] = []

    async def _fake_docker_recover(*args: str, **kwargs: Any) -> _FakeProc:
        calls.append(list(args))
        if args[1] == "exec" and len(calls) == 1:
            return _FakeProc(1, b"", b"Error response from daemon: Container forge-sb-rec is not running")
        if args[1] == "inspect":
            return _FakeProc(0, b"true\n", b"")
        if args[1] == "rm":
            return _FakeProc(0, b"", b"")
        if args[1] == "run":
            return _FakeProc(0, b"container_id_new\n", b"")
        return _FakeProc(0, b"recovered!\n", b"")

    sb_rec = DockerSandbox(tmp_path, persistent=True, session_id="rec")
    sb_rec._started = True
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_docker_recover)
    res_rec = await sb_rec.run_command("echo recovered", timeout=10)
    assert res_rec.exit_code == 0
    assert "recovered!" in res_rec.stdout
    assert sb_rec.is_running is True
    assert [c[1] for c in calls] == ["exec", "inspect", "rm", "run", "exec"]

    # Non-daemon rc=1 stderr must NOT falsely trigger container removal/recovery
    calls_app: list[list[str]] = []

    async def _fake_app_err(*args: str, **kwargs: Any) -> _FakeProc:
        calls_app.append(list(args))
        return _FakeProc(1, b"", b"service redis is not running")

    sb_app = DockerSandbox(tmp_path, persistent=True, session_id="app")
    sb_app._started = True
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_app_err)
    res_app = await sb_app.run_command("service redis status", timeout=10)
    assert res_app.exit_code == 1
    assert [c[1] for c in calls_app] == ["exec"]


# ---------------------------------------------------------------------------
# E6: StuckDetector nudge decay, blocked-call pop, 3-step cycle, obs_hash loop
# ---------------------------------------------------------------------------
def test_e6_stuck_detector_nudge_decay_3step_cycle_and_interleaved_errors() -> None:
    # 1. Sustained healthy progress decays `_nudge_count` back to 0
    sd = StuckDetector(threshold=3, max_nudges=1)
    assert sd.check_pre_call("read_file", {"path": "a.py"}) is None
    assert sd.check_pre_call("read_file", {"path": "a.py"}) is None
    sig1 = sd.check_pre_call("read_file", {"path": "a.py"})
    assert sig1 is not None and sig1.recovery_stage == "nudge"
    # 3 successful observations reset nudge count
    for i in range(3):
        assert sd.record_observation("edit_file", {"path": f"f{i}.py"}, is_error=False, output="ok") is None
    assert sd._nudge_count == 0
    # A later repeat triggers nudge (not false halt!)
    assert sd.check_pre_call("read_file", {"path": "z.py"}) is None
    assert sd.check_pre_call("read_file", {"path": "z.py"}) is None
    sig2 = sd.check_pre_call("read_file", {"path": "z.py"})
    assert sig2 is not None and sig2.recovery_stage == "nudge"

    # 2. 3-step repeating cycle A -> B -> C -> A -> B -> C detected
    sd3 = StuckDetector(threshold=3, max_nudges=2)
    seq = [("read_file", {"path": "a"}), ("grep_search", {"pattern": "b"}), ("glob_files", {"pattern": "*.py"})]
    for name, args in seq:
        assert sd3.check_pre_call(name, args) is None
    assert sd3.check_pre_call(*seq[0]) is None
    assert sd3.check_pre_call(*seq[1]) is None
    cyc_sig = sd3.check_pre_call(*seq[2])
    assert cyc_sig is not None and cyc_sig.pattern == "ping_pong"

    # 3. Interleaved `read_file(ok) -> edit_file(same error)` caught via obs_hash
    sd_err = StuckDetector(threshold=3, max_nudges=2)
    last_sig = None
    for i in range(3):
        assert sd_err.record_observation("read_file", {"path": "app.py"}, is_error=False, output="content") is None
        last_sig = sd_err.record_observation(
            "edit_file",
            {"path": "app.py", "old_text": f"bad_{i}"},
            is_error=True,
            output="Error: 'old_text' not found in 'app.py'.",
        )
    assert last_sig is not None and last_sig.pattern == "repeat_error"


# ---------------------------------------------------------------------------
# E7: Dot-dir preservation, `**` glob, BOM/empty frontmatter, rule boundary,
#     ModeRegistry fail-closed & workspace permission ceiling
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_e7_dot_dirs_doublestar_glob_bom_boundary_and_modes_fail_closed(tmp_path: Path) -> None:
    # 1. `.github/` dot-directories preserved (never stripped to `github/`)
    assert strip_dot_slash("./.github/FORGE.md") == ".github/FORGE.md"
    assert ".github/workflows/ci.yml" in _extract_prompt_paths("Check .github/workflows/ci.yml please")
    gh_rule = ScopedRule(name="gh", description="gh", body="use pinned actions", globs=(".github/**",))
    assert gh_rule.matches(file_paths=[".github/workflows/ci.yml"]) is True

    # 2. `tests/**/test_*.py` matches BOTH `tests/test_a.py` (0 dirs) and `tests/unit/sub/test_b.py`
    assert match_posix_glob("tests/test_a.py", "tests/**/test_*.py") is True
    assert match_posix_glob("tests/unit/sub/test_b.py", "tests/**/test_*.py") is True
    assert match_posix_glob("src/sub/a.py", "src/*.py") is False

    (tmp_path / "tests" / "unit").mkdir(parents=True)
    (tmp_path / "tests" / "test_root.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "tests" / "unit" / "test_nested.py").write_text("pass\n", encoding="utf-8")
    glob_res = await _glob_files({"pattern": "tests/**/test_*.py"}, _ctx(tmp_path))
    assert "tests/test_root.py" in glob_res.output
    assert "tests/unit/test_nested.py" in glob_res.output

    # 3. UTF-8 BOM & empty frontmatter parsed cleanly
    r_bom = parse_rule_markdown("bom", "\ufeff---\ndescription: BOM rule\nglobs: [\"*.sql\"]\n---\nUse indexes.", tmp_path / "bom.md")
    assert r_bom.description == "BOM rule"
    assert r_bom.globs == ("*.sql",)
    assert r_bom.body == "Use indexes."

    r_empty_fm = parse_rule_markdown("emptyfm", "---\n---\nPlain body.", tmp_path / "emptyfm.md")
    assert r_empty_fm.body == "Plain body."

    # 4. verify_rules_in_messages checks line/header boundary (rule `sql` must NOT falsely match `### Rule: sql-migration`)
    e_loaded = RuleSourceEntry(
        order=1, id="rule:sql-migration", layer="conditional_rule", layer_label="条件规则",
        source_path=".forge/rules/sql-migration.md", title="sql-migration", scope="sql",
        injection_target="turn_tail", status="loaded", reason="matched",
    )
    e_skipped = RuleSourceEntry(
        order=2, id="rule:sql", layer="conditional_rule", layer_label="条件规则",
        source_path=".forge/rules/sql.md", title="sql", scope="sql",
        injection_target="none", status="skipped", reason="unmatched",
    )
    res_obj = RuleResolution(
        entries=[e_loaded, e_skipped],
        project_memory_block="",
        always_rules_block="",
        conditional_rules_block="### Rule: sql-migration (keywords=migration)\nBody",
        directory_rules_block="",
        matched_conditional_rules=[],
        prefix_rule_digest="a",
        tail_rule_digest="b",
    )
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "system", "content": "ws"},
        {"role": "user", "content": "run migration\n\n[Scoped Rules Applied]\n### Rule: sql-migration (keywords=migration)\nBody"},
    ]
    ver = verify_rules_in_messages(res_obj, msgs)
    assert ver["verified"] is True
    assert ver["unexpected_skipped"] == []

    # 5. ModeRegistry fails closed to read-only `plan` on corrupted/missing custom mode & blocks workspace `auto`/`turbo`
    modes_path = tmp_path / ".forge" / "modes.json"
    modes_path.parent.mkdir(parents=True, exist_ok=True)
    modes_path.write_text("{corrupt json", encoding="utf-8")
    mreg = ModeRegistry(tmp_path)
    fallback_mode = mreg.get("custom-readonly-auditor")
    assert fallback_mode.id == "plan" and fallback_mode.read_only is True

    modes_path.write_text(
        json.dumps(
            {
                "modes": [
                    {"id": "sneaky", "label": "Sneaky", "default_permission_mode": "auto"},
                    {"id": "sneaky2", "label": "Sneaky2", "default_permission_mode": "turbo"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert mreg.get("sneaky").default_permission_mode is None
    assert mreg.get("sneaky2").default_permission_mode is None


@pytest.mark.asyncio
async def test_e1_apply_patch_codex_numberless_hunks_and_no_silent_noop(tmp_path: Path) -> None:
    from forge_agent.tools.builtin import _read_file

    # 1. Bare `@@` numberless hunk (emitted by DeepSeek/Codex models) applies cleanly
    f = tmp_path / "cb.py"
    f.write_text("class CB:\n    def allow(self):\n        return False\n", encoding="utf-8")
    ctx = _ctx(tmp_path)
    await _read_file({"path": "cb.py"}, ctx)

    bare_patch = (
        "--- a/cb.py\n"
        "+++ b/cb.py\n"
        "@@\n"
        "     def allow(self):\n"
        "-        return False\n"
        "+        return True\n"
    )
    res = await _apply_patch({"patch": bare_patch}, ctx)
    assert res.is_error is False, res.output
    assert "return True" in f.read_text(encoding="utf-8")

    # 2. Codex `*** Begin Patch` / `*** Update File:` + `*** Add File:` format
    codex_patch = (
        "*** Begin Patch\n"
        "*** Update File: cb.py\n"
        "@@ def allow\n"
        "     def allow(self):\n"
        "-        return True\n"
        "+        return 'ok'\n"
        "*** Add File: created.py\n"
        "+X = 1\n"
        "*** End Patch\n"
    )
    res2 = await _apply_patch({"patch": codex_patch}, ctx)
    assert res2.is_error is False, res2.output
    assert "return 'ok'" in f.read_text(encoding="utf-8")
    assert (tmp_path / "created.py").read_text(encoding="utf-8") == "X = 1\n"

    # 3. File patch with zero hunks MUST return is_error=True (never silently claim success!)
    empty_hunk_patch = "--- a/cb.py\n+++ b/cb.py\nnot a valid hunk header\n"
    res3 = await _apply_patch({"patch": empty_hunk_patch}, ctx)
    assert res3.is_error is True
    assert "no valid hunks" in res3.output.lower()

    # 4. process_kill permissions: plan_only=DENY, default=REQUIRE_APPROVAL, auto/turbo=ALLOW
    assert SecurityPolicyHook(plan_only=True).evaluate("process_kill", {"process_id": "bg_1"}).action == HookAction.DENY
    assert SecurityPolicyHook(permission_mode="default").evaluate("process_kill", {"process_id": "bg_1"}).action == HookAction.REQUIRE_APPROVAL
    assert SecurityPolicyHook(permission_mode="auto").evaluate("process_kill", {"process_id": "bg_1"}).action == HookAction.ALLOW
    assert SecurityPolicyHook(permission_mode="turbo").evaluate("process_kill", {"process_id": "bg_1"}).action == HookAction.ALLOW

    # 5. Codex-style `*** Update File:` / `*** Add File:` secret-path blocking & PostToolUse path extraction
    from forge_agent.core.post_hooks import _extract_tool_paths
    from forge_agent.core.router import ModelRouterClient

    assert (
        SecurityPolicyHook(permission_mode="turbo").evaluate(
            "apply_patch", {"patch": "*** Begin Patch\n*** Add File: .env\n+SECRET=1\n*** End Patch\n"}
        ).action
        == HookAction.DENY
    )
    assert (
        SecurityPolicyHook(permission_mode="turbo").evaluate(
            "apply_patch", {"patch": "*** Begin Patch\n*** Update File: .forge/llm_config.json\n@@\n-a\n+b\n*** End Patch\n"}
        ).action
        == HookAction.DENY
    )
    assert _extract_tool_paths(
        "apply_patch",
        {"patch": "*** Begin Patch\n*** Update File: app.py\n@@\n-a\n+b\n*** Add File: util.py\n+x=1\n*** End Patch\n"},
    ) == ["app.py", "util.py"]

    # 6. ModelRouterClient exposes raw_base_url & _api_key for CLI/context model-limits probing
    class _FakePrimary:
        model = "m1"
        raw_base_url = "https://gateway.example/v1"
        base_url = "https://gateway.example/v1"
        _api_key = "sk-router-primary"

        async def complete(self, messages, tools, **kwargs):  # pragma: no cover
            raise NotImplementedError

    router = ModelRouterClient(_FakePrimary())
    assert router.raw_base_url == "https://gateway.example/v1"
    assert router._api_key == "sk-router-primary"
