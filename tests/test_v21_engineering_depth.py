"""ForgeAgent v0.21.0 tests: ripgrep acceleration + Python fallback, Stale Read Guard,
atomic multi-file apply_patch, WorkerSubagent (with optional Git Worktree isolation),
and Anthropic/OpenRouter explicit cache_control breakpoint injection.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMResponse,
    ToolCall,
    estimate_llm_cost_usd,
    inject_anthropic_cache_control,
    is_anthropic_model,
)
from forge_agent.core.subagent import WorkerSubagent, build_worker_subagent_tool
from forge_agent.sandbox import LocalSandbox
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


# ---------------------------------------------------------------------------
# 1. grep_search: ripgrep (rg) acceleration & seamless Python fallback
# ---------------------------------------------------------------------------


async def test_grep_search_ripgrep_and_python_fallback(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "alpha.py").write_text("def hello_forge():\n    return 42\n", encoding="utf-8")
    (tmp_path / "beta.py").write_text("value = hello_forge()\n", encoding="utf-8")
    (tmp_path / ".forgeignore").write_text("ignored.py\n", encoding="utf-8")
    (tmp_path / "ignored.py").write_text("hello_forge_ignored = 1\n", encoding="utf-8")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")

    # Force pure-Python fallback path
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    py_res = await reg.execute("grep_search", {"pattern": "hello_forge"}, ctx)
    assert not py_res.is_error
    assert py_res.metadata["engine"] == "python"
    assert "alpha.py:1:" in py_res.output
    assert "beta.py:1:" in py_res.output
    assert "ignored.py" not in py_res.output

    # If rg is installed on this host, verify real ripgrep engine too
    monkeypatch.undo()
    if shutil.which("rg"):
        rg_res = await reg.execute("grep_search", {"pattern": "hello_forge"}, ctx)
        assert not rg_res.is_error
        assert rg_res.metadata["engine"] == "ripgrep"
        assert "alpha.py:1:" in rg_res.output
        assert "ignored.py" not in rg_res.output


# ---------------------------------------------------------------------------
# 2. Stale Read Guard: detects external concurrent edits before overwriting
# ---------------------------------------------------------------------------


async def test_stale_read_guard_blocks_external_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "service.py"
    target.write_text("def greet():\n    return 'v1'\n", encoding="utf-8")

    reg = build_default_registry()
    shared_fp: dict[str, tuple[int, str]] = {}
    ctx = ToolContext(
        workspace_root=tmp_path,
        sandbox=LocalSandbox(tmp_path),
        session_id="s1",
        run_id="r1",
        file_fingerprints=shared_fp,
    )

    # 1. Agent reads the file -> fingerprint recorded
    r_read = await reg.execute("read_file", {"path": "service.py"}, ctx)
    assert not r_read.is_error

    # 2. User edits the file externally behind the agent's back
    target.write_text("def greet():\n    return 'v1_user_hotfix'\n", encoding="utf-8")

    # 3. Agent attempts edit_file / write_file -> blocked with StaleReadError!
    r_edit = await reg.execute(
        "edit_file",
        {"path": "service.py", "old_text": "v1_user_hotfix", "new_text": "v2"},
        ctx,
    )
    assert r_edit.is_error
    assert "StaleReadError" in r_edit.output

    r_write = await reg.execute("write_file", {"path": "service.py", "content": "overwritten\n"}, ctx)
    assert r_write.is_error
    assert "StaleReadError" in r_write.output

    # 4. Agent re-reads -> fingerprint refreshed -> subsequent edits succeed cleanly
    r_read2 = await reg.execute("read_file", {"path": "service.py"}, ctx)
    assert not r_read2.is_error
    r_edit2 = await reg.execute(
        "edit_file",
        {"path": "service.py", "old_text": "v1_user_hotfix", "new_text": "v2"},
        ctx,
    )
    assert not r_edit2.is_error
    assert "'v2'" in target.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 3. apply_patch: atomic multi-file Unified Diff + security hook enforcement
# ---------------------------------------------------------------------------


async def test_apply_patch_atomic_multifile_and_rollback_on_mismatch(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("z = 10\n", encoding="utf-8")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")

    # Failing second file hunk must abort atomically — a.py must stay untouched!
    bad_patch = (
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-x = 1\n"
        "+x = 99\n"
        " y = 2\n"
        "--- a/b.py\n"
        "+++ b/b.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-z = DOES_NOT_EXIST\n"
        "+z = 20\n"
    )
    bad_res = await reg.execute("apply_patch", {"patch": bad_patch}, ctx)
    assert bad_res.is_error
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "x = 1\ny = 2\n"

    # Valid multi-file patch (modifies a.py + b.py + creates c.py) succeeds atomically
    good_patch = (
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-x = 1\n"
        "+x = 99\n"
        " y = 2\n"
        "--- a/b.py\n"
        "+++ b/b.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-z = 10\n"
        "+z = 20\n"
        "--- /dev/null\n"
        "+++ b/c.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+created = True\n"
    )
    ok_res = await reg.execute("apply_patch", {"patch": good_patch}, ctx)
    assert not ok_res.is_error, ok_res.output
    assert (tmp_path / "a.py").read_text(encoding="utf-8") == "x = 99\ny = 2\n"
    assert (tmp_path / "b.py").read_text(encoding="utf-8") == "z = 20\n"
    assert (tmp_path / "c.py").read_text(encoding="utf-8") == "created = True\n"
    assert ok_res.metadata["files_count"] == 3

    # SecurityPolicyHook blocks apply_patch targeting .env and blocks in plan_only mode
    sec_plan = SecurityPolicyHook(plan_only=True)
    assert sec_plan.evaluate("apply_patch", {"patch": good_patch}).action == HookAction.DENY
    sec_code = SecurityPolicyHook(plan_only=False, permission_mode="turbo")
    env_patch = "--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-A=1\n+A=2\n"
    assert sec_code.evaluate("apply_patch", {"patch": env_patch}).action == HookAction.DENY


# ---------------------------------------------------------------------------
# 4. WorkerSubagent (`delegate_task`) + optional isolated Git Worktree
# ---------------------------------------------------------------------------


async def test_worker_subagent_with_git_worktree_isolation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "math_util.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeTest"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    class _WorkerStubLLM:
        model = "worker-stub"

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], **kwargs: Any) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    content="Fixing add() in isolated worktree.",
                    tool_calls=[
                        ToolCall(
                            id="wt_tc_1",
                            name="edit_file",
                            arguments={
                                "path": "math_util.py",
                                "old_text": "return a - b",
                                "new_text": "return a + b",
                            },
                        )
                    ],
                    prompt_tokens=120,
                    completion_tokens=30,
                    model=self.model,
                )
            return LLMResponse(
                content="Fixed add() to return a + b inside isolated worktree.",
                prompt_tokens=150,
                completion_tokens=20,
                model=self.model,
            )

    tool = build_worker_subagent_tool(llm=_WorkerStubLLM(), sandbox=LocalSandbox(repo), max_steps=4)
    ctx = ToolContext(workspace_root=repo, sandbox=LocalSandbox(repo), session_id="s1", run_id="r1")
    res = await tool.handler(
        {"task": "Fix add() bug", "use_worktree": True, "branch_name": "fix-add"},
        ctx,
    )
    assert not res.is_error, res.output
    assert "math_util.py" in res.metadata["files_modified"]
    wt_path = Path(res.metadata["worktree_path"])
    assert wt_path.is_dir()
    # Isolated worktree has the fix, while main repo working tree stays completely untouched!
    assert "return a + b" in (wt_path / "math_util.py").read_text(encoding="utf-8")
    assert "return a - b" in (repo / "math_util.py").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 5. Anthropic / OpenRouter explicit cache_control breakpoints & Claude pricing
# ---------------------------------------------------------------------------


def test_anthropic_cache_control_breakpoints_and_pricing() -> None:
    assert is_anthropic_model("anthropic/claude-3.7-sonnet", "https://openrouter.ai/api/v1") is True
    assert is_anthropic_model("claude-sonnet-4-20250514", "https://api.anthropic.com/v1") is True
    assert is_anthropic_model("deepseek-chat", "https://api.deepseek.com/v1") is False

    raw_msgs = [
        {"role": "system", "content": "Static system prompt."},
        {"role": "system", "content": "[Workspace Context] frozen repo map"},
        {"role": "user", "content": "Fix bug in app.py"},
        {"role": "assistant", "content": "Reading app.py"},
        {"role": "tool", "tool_call_id": "tc1", "content": "1 | def f(): pass"},
    ]
    cached = inject_anthropic_cache_control(raw_msgs)
    # Original messages must NOT be mutated
    assert isinstance(raw_msgs[0]["content"], str)
    # First two system messages get ephemeral cache_control breakpoints
    assert cached[0]["content"][0]["cache_control"] == {"type": "ephemeral"}
    assert cached[1]["content"][0]["cache_control"] == {"type": "ephemeral"}
    # Latest eligible assistant/user message gets a rolling history breakpoint;
    # role="tool" string content is NEVER converted into a structured array (Anthropic 400 safety)
    assert cached[3]["content"][0]["cache_control"] == {"type": "ephemeral"}
    assert isinstance(cached[4]["content"], str)

    # Claude cache hit discount reduces cost dramatically (~90% off cached input)
    uncached_cost = estimate_llm_cost_usd("claude-3.7-sonnet", prompt_tokens=100_000, completion_tokens=1_000, cached_tokens=0)
    cached_cost = estimate_llm_cost_usd("claude-3.7-sonnet", prompt_tokens=100_000, completion_tokens=1_000, cached_tokens=90_000)
    assert cached_cost < uncached_cost * 0.25
