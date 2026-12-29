"""Wave D regression tests covering G1-G6 and U1-U2 (100% deterministic offline)."""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import click
import pytest

from forge_agent.core.approval import ApprovalManager
from forge_agent.core.checkpoints import (
    _replace as cp_replace,
    capture_pre_edit_snapshot,
    file_version,
    rollback_batch,
    version,
)
from forge_agent.core.diff_hunks import (
    apply_selected_hunks,
    classify_hunk_against_text,
    parse_diff_hunks,
    revert_single_hunk,
)
from forge_agent.core.git_review import commit as git_review_commit
from forge_agent.core.git_review import review as git_review_inspect
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.model_limits import ModelLimits, get_model_limits_registry
from forge_agent.core.recovery import _clean_patch_path, inspect_session_recovery
from forge_agent.core.shadow_git import (
    capture_workspace_change,
    capture_workspace_snapshot,
    preview_restore,
)
from forge_agent.core.worker_handoff import (
    adopt_worker_handoff,
    capture_worker_handoff,
    preview_worker_handoff,
    reject_worker_handoff,
    undo_worker_handoff,
)
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.sandbox.worktree import (
    create_worktree,
    remove_worktree,
    resolve_git_root,
    resolve_worktree_root,
)
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry


def _git_sync(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _init_git_repo(repo: Path, *, initial_commit: bool = True) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git_sync(repo, "init")
    _git_sync(repo, "config", "user.name", "Forge Tester")
    _git_sync(repo, "config", "user.email", "tester@forge.local")
    if initial_commit:
        (repo / "README.md").write_text("hello\n", encoding="utf-8")
        _git_sync(repo, "add", "README.md")
        _git_sync(repo, "commit", "-m", "initial")


async def _async_git(ws: Path, *args: str, timeout: float = 10.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        "git",
        *args,
        cwd=str(ws),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return (
        proc.returncode if proc.returncode is not None else -1,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
    )


# ==================== G1: diff_hunks.py ====================


def test_g1_diff_hunks_zero_context_and_empty_file_conflict() -> None:
    # 1. parse_diff_hunks stops before next file's --- / +++ header even if hunk line counts are malformed
    truncated_multi = (
        "--- a/file1.py\n"
        "+++ b/file1.py\n"
        "@@ -1,5 +1,5 @@\n"
        " a\n"
        "-b\n"
        "+B\n"
        "--- a/file2.py\n"
        "+++ b/file2.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-x\n"
        "+y\n"
    )
    hunks = parse_diff_hunks(truncated_multi)
    assert len(hunks) == 2
    assert all(not ln.startswith("--- a/file2.py") for ln in hunks[0].lines)
    assert hunks[1].lines == ["-x", "+y"]

    # 2. 0-context pure deletion revert restores line at EXACT index (not off-by-1)
    # Deleting line 3 ('c') from ['a', 'b', 'c', 'd', 'e'] yields @@ -3,1 +2,0 @@
    h_del_mid = parse_diff_hunks("@@ -3,1 +2,0 @@\n-c\n")[0]
    assert revert_single_hunk("a\nb\nd\ne\n", h_del_mid) == "a\nb\nc\nd\ne\n"

    # Deleting last line 5 ('e') yields @@ -5,1 +4,0 @@
    h_del_end = parse_diff_hunks("@@ -5,1 +4,0 @@\n-e\n")[0]
    assert revert_single_hunk("a\nb\nc\nd\n", h_del_end) == "a\nb\nc\nd\ne\n"

    # Deleting line 1 ('a') yields @@ -1,1 +0,0 @@
    h_del_top = parse_diff_hunks("@@ -1,1 +0,0 @@\n-a\n")[0]
    assert revert_single_hunk("b\nc\n", h_del_top) == "a\nb\nc\n"

    # 3. 0-context pure insertion forward-apply inserts AFTER old_start (index == old_start, not old_start - 1)
    h_ins_after_2 = parse_diff_hunks("@@ -2,0 +3,1 @@\n+X\n")[0]
    assert apply_selected_hunks("a\nb\nc\n", [h_ins_after_2], [0]) == "a\nb\nX\nc\n"
    assert classify_hunk_against_text("a\nb\nc\n", h_ins_after_2) == "clean"
    assert classify_hunk_against_text("a\nb\nX\nc\n", h_ins_after_2) == "already_applied"
    assert classify_hunk_against_text("a\n", h_ins_after_2) == "conflict"

    # 4. Empty-file hunk (@@ -0,0 +1,2 @@) must classify as 'conflict' when file is no longer empty
    h_empty = parse_diff_hunks("@@ -0,0 +1,2 @@\n+foo\n+bar\n")[0]
    assert classify_hunk_against_text("", h_empty) == "clean"
    assert apply_selected_hunks("", [h_empty], [0]) == "foo\nbar\n"
    assert classify_hunk_against_text("foo\nbar\n", h_empty) == "already_applied"
    assert classify_hunk_against_text("user_wrote_something\n", h_empty) == "conflict"
    with pytest.raises(ValueError, match="conflicts"):
        apply_selected_hunks("user_wrote_something\n", [h_empty], [0])


# ==================== G2: worker_handoff.py ====================


def test_g2_worker_handoff_subdir_and_concurrency_and_undo_compensation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "mono"
    _init_git_repo(repo)
    pkg = repo / "pkg"
    pkg.mkdir()
    (pkg / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    (repo / "outside.txt").write_text("root file\n", encoding="utf-8")
    _git_sync(repo, "add", ".")
    _git_sync(repo, "commit", "-m", "add pkg")

    store = SessionStore(tmp_path / "forge.db")
    sess = store.create_session(workspace=str(pkg))

    async def _run() -> None:
        wt = await create_worktree(pkg, "sub-fix")
        wt_root = Path(wt.path)
        # Modify file inside pkg/ AND modify a file outside pkg/
        (wt_root / "pkg" / "app.py").write_text("x = 10\ny = 2\n", encoding="utf-8")
        (wt_root / "pkg" / "new_mod.py").write_text("z = 3\n", encoding="utf-8")
        (wt_root / "outside.txt").write_text("changed outside\n", encoding="utf-8")

        handoff = await capture_worker_handoff(
            store=store,
            session_id=sess["id"],
            run_id="run_sub",
            subagent_id="wrk_1",
            main_workspace=pkg,
            worktree_path=wt_root,
            worktree_branch=wt.branch,
            base_commit=wt.base_commit,
            worker_status="completed",
        )
        # Paths must be workspace-relative (no double-prefix pkg/pkg/app.py, and outside.txt excluded!)
        assert handoff["changed_paths"] == ["app.py", "new_mod.py"]

        prev = await preview_worker_handoff(pkg, handoff)
        statuses = {f["path"]: f["status"] for f in prev["files"]}
        assert statuses == {"app.py": "clean", "new_mod.py": "clean"}

        # Concurrency: two concurrent adopt calls -> exactly one succeeds, the second rejects cleanly
        r1, r2 = await asyncio.gather(
            adopt_worker_handoff(
                store=store,
                main_workspace=pkg,
                handoff_id=handoff["id"],
                preview_id=prev["preview_id"],
                selected_paths=["app.py", "new_mod.py"],
                run_verification=False,
            ),
            adopt_worker_handoff(
                store=store,
                main_workspace=pkg,
                handoff_id=handoff["id"],
                preview_id=prev["preview_id"],
                selected_paths=["app.py", "new_mod.py"],
                run_verification=False,
            ),
            return_exceptions=True,
        )
        ok_res = [r for r in (r1, r2) if not isinstance(r, Exception)]
        err_res = [r for r in (r1, r2) if isinstance(r, Exception)]
        assert len(ok_res) == 1 and len(err_res) == 1
        assert (pkg / "app.py").read_text(encoding="utf-8") == "x = 10\ny = 2\n"
        assert (pkg / "new_mod.py").read_text(encoding="utf-8") == "z = 3\n"

        # Rejecting an already-adopted handoff must fail atomically
        with pytest.raises(ValueError):
            reject_worker_handoff(store=store, handoff_id=handoff["id"])

        # Mid-undo failure compensation: fail on writing the 2nd file during undo,
        # verify the 1st already-reverted file is compensated back to post-adopt content!
        import forge_agent.core.worker_handoff as wh_mod

        orig_write = wh_mod._atomic_write_file
        call_n = {"n": 0}

        def _flaky_write(path: Path, text: str | None) -> None:
            call_n["n"] += 1
            if call_n["n"] == 2:
                raise OSError("simulated disk full on 2nd undo write")
            orig_write(path, text)

        monkeypatch.setattr(wh_mod, "_atomic_write_file", _flaky_write)
        with pytest.raises(OSError, match="simulated disk full"):
            await undo_worker_handoff(store=store, main_workspace=pkg, handoff_id=handoff["id"])
        monkeypatch.setattr(wh_mod, "_atomic_write_file", orig_write)

        # Both files must still be at post-adopt content and status still 'adopted'
        assert (pkg / "app.py").read_text(encoding="utf-8") == "x = 10\ny = 2\n"
        assert (pkg / "new_mod.py").read_text(encoding="utf-8") == "z = 3\n"
        assert store.get_worker_handoff(handoff["id"])["status"] == "adopted"

        # Now real undo succeeds cleanly
        undone = await undo_worker_handoff(store=store, main_workspace=pkg, handoff_id=handoff["id"])
        assert undone["handoff"]["status"] == "undone"
        assert (pkg / "app.py").read_text(encoding="utf-8") == "x = 1\ny = 2\n"
        assert not (pkg / "new_mod.py").exists()

    asyncio.run(_run())


# ==================== G3: git_review.py & shadow_git.py ====================


def test_g3_git_review_numstat_empty_repo_and_shadow_git_secrets(tmp_path: Path) -> None:
    # 1. Text file literally containing "Binary files " must NOT be blocked; true binary MUST be blocked
    repo = tmp_path / "rev_repo"
    _init_git_repo(repo)
    (repo / "notes.txt").write_text("line1\n", encoding="utf-8")
    (repo / "blob.bin").write_bytes(b"\x00\x01\x02\x03")
    _git_sync(repo, "add", "notes.txt", "blob.bin")
    _git_sync(repo, "commit", "-m", "add text and bin")

    (repo / "notes.txt").write_text("line1\nBinary files a/x and b/x differ\n", encoding="utf-8")
    (repo / "blob.bin").write_bytes(b"\x00\x01\x02\x04\xff")

    async def _run_review() -> None:
        res = await git_review_inspect(repo, repo, _async_git, lambda _p: False)
        by_path = {f["path"]: f for f in res["files"]}
        assert by_path["notes.txt"]["blocked"] == ""
        assert "Binary files a/x and b/x differ" in by_path["notes.txt"]["diff"]
        assert "二进制" in by_path["blob.bin"]["blocked"]

    asyncio.run(_run_review())

    # 2. Empty repo (no HEAD): failed commit cleans up `add -N` via `git rm --cached`, never leaving ` A`
    empty_repo = tmp_path / "empty_repo"
    _init_git_repo(empty_repo, initial_commit=False)
    (empty_repo / "first.txt").write_text("hello\n", encoding="utf-8")

    class _Req:
        def __init__(self, preview_id: str, paths: list[str], message: str) -> None:
            self.preview_id = preview_id
            self.paths = paths
            self.message = message

    async def _failing_commit_git(ws: Path, *args: str, timeout: float = 10.0) -> tuple[int, str, str]:
        if "commit" in args:
            return 1, "", "simulated pre-commit hook failure"
        return await _async_git(ws, *args, timeout=timeout)

    async def _run_empty_commit() -> None:
        rev1 = await git_review_inspect(empty_repo, empty_repo, _async_git, lambda _p: False)
        assert rev1["files"][0]["status"] == "??"
        with pytest.raises(ValueError, match="simulated pre-commit hook failure"):
            await git_review_commit(
                empty_repo,
                empty_repo,
                _Req(rev1["preview_id"], ["first.txt"], "init"),
                _failing_commit_git,
                lambda _p: False,
            )
        # File must be back to untracked (`??`), NOT stuck in ` A` mixed state!
        rev2 = await git_review_inspect(empty_repo, empty_repo, _async_git, lambda _p: False)
        assert rev2["files"][0]["status"] == "??"
        assert rev2["files"][0]["blocked"] == ""

    asyncio.run(_run_empty_commit())

    # 3. Shadow Git upgrades old exclude file to block *.pem / *.key / id_rsa / .npmrc / .netrc
    ws = tmp_path / "shadow_ws"
    ws.mkdir()
    (ws / "app.py").write_text("v = 1\n", encoding="utf-8")
    # Pre-seed an old shadow repo with minimal exclude file (missing *.pem / .npmrc)
    shadow_dir = ws / ".forge" / "shadow_git"
    shadow_dir.mkdir(parents=True)
    _git_sync(ws, "init", "--bare", str(shadow_dir))
    (shadow_dir / "info" / "exclude").write_text(".git/\n.forge/\n.env\n", encoding="utf-8")

    (ws / "server.pem").write_text("PRIVATE KEY SECRET\n", encoding="utf-8")
    (ws / "id_rsa").write_text("SSH SECRET\n", encoding="utf-8")
    (ws / ".npmrc").write_text("//registry/:_authToken=secret\n", encoding="utf-8")

    async def _run_shadow() -> None:
        before = await capture_workspace_snapshot(ws)
        assert before is not None
        exclude_text = (shadow_dir / "info" / "exclude").read_text(encoding="utf-8")
        assert "*.pem" in exclude_text and ".npmrc" in exclude_text and "id_rsa" in exclude_text

        (ws / "app.py").write_text("v = 2\n", encoding="utf-8")
        (ws / "server.pem").write_text("CHANGED SECRET\n", encoding="utf-8")
        after, diff = await capture_workspace_change(ws, before)
        assert after is not None
        assert "server.pem" not in diff
        assert "id_rsa" not in diff
        assert ".npmrc" not in diff
        assert "app.py" in diff

        # Even if a secret file somehow existed in an old tree, preview_restore MUST mark it protected
        plan = await preview_restore(ws, before, after)
        assert [f["path"] for f in plan["files"]] == ["app.py"]
        assert plan["files"][0]["protected"] == ""

    asyncio.run(_run_shadow())


# ==================== G4: worktree.py & checkpoints.py ====================


def test_g4_worktree_common_dir_ignored_prune_and_checkpoints_links_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "wt_repo"
    _init_git_repo(repo)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
    _git_sync(repo, "add", ".")
    _git_sync(repo, "commit", "-m", "add gitignore and mod")

    async def _run_wt() -> None:
        wt = await create_worktree(repo, "feat-1")
        wt_path = Path(wt.path)
        # resolve_git_root inside linked worktree returns MAIN repo root!
        assert await resolve_git_root(wt_path) == repo.resolve()
        # resolve_worktree_root returns the worktree's own toplevel!
        assert await resolve_worktree_root(wt_path) == wt_path.resolve()

        # git_review.review inside linked worktree with main root still lists worktree edits!
        (wt_path / "mod.py").write_text("x = 2\n", encoding="utf-8")
        rev = await git_review_inspect(wt_path, await resolve_git_root(wt_path), _async_git, lambda _p: False)
        assert [f["path"] for f in rev["files"]] == ["mod.py"]
        (wt_path / "mod.py").write_text("x = 1\n", encoding="utf-8")

        # Create gitignored __pycache__/mod.pyc -> remove_worktree(force=False) MUST succeed!
        cache_dir = wt_path / "__pycache__"
        cache_dir.mkdir()
        (cache_dir / "mod.pyc").write_bytes(b"\x00\x01")
        rem = await remove_worktree(repo, str(wt_path), force=False)
        assert rem["status"] == "removed"
        assert not wt_path.exists()

        # Missing worktree directory -> remove_worktree prunes cleanly instead of crashing!
        wt2 = await create_worktree(repo, "feat-2")
        wt2_path = Path(wt2.path)
        shutil.rmtree(wt2_path)
        rem2 = await remove_worktree(repo, str(wt2_path), force=False)
        assert rem2["status"] == "removed"
        assert rem2.get("pruned") is True

    asyncio.run(_run_wt())

    # Checkpoints: Windows read-only replace leaves no temp files & restores content + permissions
    ws = tmp_path / "cp_ws"
    ws.mkdir()
    ro_file = ws / "readonly.txt"
    ro_file.write_text("old_ro\n", encoding="utf-8")
    ro_file.chmod(stat.S_IREAD)
    try:
        cp_replace(ro_file, "new_ro\n")
        assert ro_file.read_text(encoding="utf-8") == "new_ro\n"
        # No stray temp files left in ws
        assert [p.name for p in ws.iterdir()] == ["readonly.txt"]
    finally:
        ro_file.chmod(stat.S_IREAD | stat.S_IWRITE)

    # Checkpoints: intermediate directory symlink / junction detected by rollback_batch
    store = SessionStore(tmp_path / "cp.db")
    sess = store.create_session(workspace=str(ws))
    sub = ws / "sub"
    sub.mkdir()
    target_f = sub / "data.txt"
    target_f.write_text("after\n", encoding="utf-8")
    cp = store.record_file_checkpoint(
        session_id=sess["id"],
        run_id="run_cp",
        step=1,
        tool_name="edit_file",
        rel_path="sub/data.txt",
        existed=True,
        before_content="before\n",
        after_version=version("after\n"),
    )

    import forge_agent.core.checkpoints as cp_mod

    orig_is_reparse = cp_mod._is_reparse_or_symlink
    monkeypatch.setattr(cp_mod, "_is_reparse_or_symlink", lambda p: p.name == "sub")
    with pytest.raises(ValueError, match="链接"):
        rollback_batch(store, ws, [cp])
    monkeypatch.setattr(cp_mod, "_is_reparse_or_symlink", orig_is_reparse)


# ==================== G5: recovery.py & loop.py ====================


def test_g5_recovery_and_duplicate_write_guard(tmp_path: Path) -> None:
    # 1. _clean_patch_path preserves dot-directories & dotfiles (.github/, .env)
    assert _clean_patch_path("a/.github/workflows/ci.yml") == ".github/workflows/ci.yml"
    assert _clean_patch_path("./.gitignore") == ".gitignore"

    ws = tmp_path / "rec_ws"
    ws.mkdir()
    store = SessionStore(tmp_path / "rec.db")
    sess = store.create_session(workspace=str(ws))

    # 2. Repeated edits to same file match checkpoints chronologically (oldest -> newest)
    f_app = ws / "app.py"
    f_app.write_bytes(b"v2\n")
    store.append_message(sess["id"], "user", "update app twice")
    store.append_message(
        sess["id"],
        "assistant",
        "",
        tool_calls=[
            {"id": "tc1", "type": "function", "function": {"name": "edit_file", "arguments": '{"path":"./app.py"}'}},
            {"id": "tc2", "type": "function", "function": {"name": "edit_file", "arguments": '{"path":"app.py"}'}},
        ],
    )
    store.append_message(sess["id"], "tool", "ok 1", tool_call_id="tc1", name="edit_file")
    store.append_message(sess["id"], "tool", "ok 2", tool_call_id="tc2", name="edit_file")
    cp1 = store.record_file_checkpoint(
        session_id=sess["id"],
        run_id="run_dup",
        step=1,
        tool_name="edit_file",
        rel_path="app.py",
        existed=True,
        before_content="v0\n",
        after_version=version("v1\n"),
    )
    cp2 = store.record_file_checkpoint(
        session_id=sess["id"],
        run_id="run_dup",
        step=2,
        tool_name="edit_file",
        rel_path="app.py",
        existed=True,
        before_content="v1\n",
        after_version=version("v2\n"),
    )
    # Also simulate PostToolUse syntax check phase after file write -> must still be after_file_write!
    store.begin_run(sess["id"], "run_dup", "update app twice")
    store.record_progress(sess["id"], "run_dup", "post_hook_result", 2, tool="edit_file")

    rec = inspect_session_recovery(store, sess["id"], ws)
    assert rec["interrupted"] is True
    assert rec["scenario"] == "after_file_write"
    write_actions = [a for a in rec["completed_actions"] if a["kind"] == "file_write"]
    assert [a["checkpoint_id"] for a in write_actions] == [cp1["id"], cp2["id"]]
    assert rec["protected_writes"]["app.py"]["checkpoint_id"] == cp2["id"]

    # 3. phase == "starting" with zero activity for new run must NOT misattribute prior turn's actions
    store.begin_run(sess["id"], "run_brand_new", "next task")
    rec_start = inspect_session_recovery(store, sess["id"], ws)
    assert rec_start["interrupted"] is True
    assert rec_start["scenario"] == "mid_step"
    assert rec_start["completed_actions"] == []
    assert rec_start["protected_writes"] == {}

    # 4. Duplicate-write guard in loop.py:
    #    - rejects false positive when old_text wasn't in before_content
    #    - blocks duplicate multi_edit & duplicate apply_patch
    ws2 = tmp_path / "loop_ws"
    ws2.mkdir()
    store2 = SessionStore(tmp_path / "loop.db")
    sess2 = store2.create_session(workspace=str(ws2))
    (ws2 / "m.py").write_bytes(b"a = 10\nb = 20\n")
    cp_m = store2.record_file_checkpoint(
        session_id=sess2["id"],
        run_id="run_prev",
        step=1,
        tool_name="multi_edit",
        rel_path="m.py",
        existed=True,
        before_content="a = 1\nb = 2\n",
        after_version=version("a = 10\nb = 20\n"),
    )
    (ws2 / "p.py").write_bytes(b"hello\nworld_new\n")
    cp_p = store2.record_file_checkpoint(
        session_id=sess2["id"],
        run_id="run_prev",
        step=1,
        tool_name="apply_patch",
        rel_path="p.py",
        existed=True,
        before_content="hello\nworld\n",
        after_version=version("hello\nworld_new\n"),
    )

    class _ScriptedLLM:
        model = "test-model"

        def __init__(self, responses: list[LLMResponse]) -> None:
            self._responses = list(responses)
            self._idx = 0

        async def complete(self, messages: Any, tools: Any, **kwargs: Any) -> LLMResponse:
            r = self._responses[self._idx]
            self._idx += 1
            return r

    patch_dup = (
        "--- a/p.py\n"
        "+++ b/p.py\n"
        "@@ -1,2 +1,2 @@\n"
        " hello\n"
        "-world\n"
        "+world_new\n"
    )
    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[
                    # Duplicate multi_edit with ./ prefix -> MUST be skipped!
                    ToolCall(
                        id="c_multi",
                        name="multi_edit",
                        arguments={
                            "path": "./m.py",
                            "edits": [
                                {"old_text": "a = 1", "new_text": "a = 10"},
                                {"old_text": "b = 2", "new_text": "b = 20"},
                            ],
                        },
                    ),
                    # Duplicate apply_patch -> MUST be skipped!
                    ToolCall(
                        id="c_patch",
                        name="apply_patch",
                        arguments={"patch": patch_dup},
                    ),
                    # Hallucinated edit_file whose old_text was NEVER in before_content -> MUST NOT be falsely skipped!
                    ToolCall(
                        id="c_halluc",
                        name="edit_file",
                        arguments={"path": "m.py", "old_text": "nonexistent_var = 999", "new_text": "a = 10"},
                    ),
                ],
            ),
            LLMResponse(content="all checked", tool_calls=[]),
        ]
    )
    sb = LocalSandbox(ws2)
    reg = build_default_registry()
    harness = AgentHarness(
        llm=llm,
        tools=reg,
        sandbox=sb,
        store=store2,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
        approval_manager=ApprovalManager(store=store2),
    )
    rec_ctx = {
        "interrupted": True,
        "protected_writes": {
            "./m.py": {"checkpoint_id": cp_m["id"], "after_version": cp_m["after_version"]},
            "p.py": {"checkpoint_id": cp_p["id"], "after_version": cp_p["after_version"]},
        },
        "fact_aware_tool_notes": {},
        "recovery_context_note": "",
    }
    res = asyncio.run(harness.run(sess2["id"], "resume", recovery_context=rec_ctx))
    assert res.status == "completed"
    tool_msgs = {m["tool_call_id"]: m["content"] for m in store2.get_messages(sess2["id"]) if m["role"] == "tool"}
    assert "Skipped duplicate multi_edit" in tool_msgs["c_multi"]
    assert "Skipped duplicate apply_patch" in tool_msgs["c_patch"]
    assert "Skipped duplicate edit" not in tool_msgs["c_halluc"]


# ==================== G6: store.py ====================


def test_g6_store_projection_rewind_connect_and_atomic_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SessionStore(tmp_path / "g6.db")
    sess = store.create_session(workspace=str(tmp_path), title="Orig")

    # 1. list_checkpoints(include_content=False) omits before_content & truncates diff_text in SQL
    big_blob = "X" * 50_000
    big_diff = "+" + ("D" * 10_000)
    store.record_file_checkpoint(
        session_id=sess["id"],
        run_id="r1",
        step=1,
        tool_name="write_file",
        rel_path="big.txt",
        existed=True,
        before_content=big_blob,
        diff_text=big_diff,
    )
    lite = store.list_checkpoints(sess["id"], include_content=False)
    assert len(lite) == 1
    assert "before_content" not in lite[0]
    assert len(lite[0]["diff_text"]) == 4000
    full = store.list_checkpoints(sess["id"], include_content=True)
    assert full[0]["before_content"] == big_blob
    assert len(full[0]["diff_text"]) == len(big_diff)

    # 2. rewind_session deletes traces & approval_requests even when no messages have seq > cutoff
    store.append_message(sess["id"], "user", "msg 1")
    time.sleep(0.02)
    store.add_trace(sess["id"], "r_intr", 1, "llm", "m", "ok")
    store.record_approval_request(
        approval_id="apr_intr",
        session_id=sess["id"],
        run_id="r_intr",
        step=1,
        tool_name="run_bash",
        arguments={"command": "echo 1"},
        reason="need approval",
    )
    store.begin_run(sess["id"], "r_intr", "msg 1")
    store.record_progress(sess["id"], "r_intr", "approval_required", 1, tool="run_bash")
    rw = store.rewind_session(sess["id"], up_to_seq=1)
    assert rw["deleted_messages"] == 0
    assert rw["deleted_traces"] == 1
    assert rw["deleted_approvals"] == 1
    assert store.get_traces(sess["id"]) == []
    assert store.list_approval_requests(sess["id"]) == []
    assert store.run_progress(sess["id"]) is None

    # Rewind to 0 clears everything including approvals
    store.record_approval_request(
        approval_id="apr_zero",
        session_id=sess["id"],
        run_id="r_zero",
        step=1,
        tool_name="run_bash",
        arguments={},
        reason="need approval",
    )
    rw0 = store.rewind_session(sess["id"], up_to_seq=0)
    assert rw0["deleted_approvals"] == 1
    assert store.list_approval_requests(sess["id"]) == []

    # 3. _connect closes sqlite3.Connection even if BEGIN IMMEDIATE raises OperationalError
    closed_flag = {"closed": False}

    class _FakeConn:
        row_factory = None
        in_transaction = False

        def execute(self, sql: str, *args: Any) -> None:
            if "BEGIN IMMEDIATE" in sql:
                raise sqlite3.OperationalError("database is locked")

        def commit(self) -> None:
            pass

        def rollback(self) -> None:
            pass

        def close(self) -> None:
            closed_flag["closed"] = True

    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: _FakeConn())
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        with store._connect(immediate=True):
            pass
    assert closed_flag["closed"] is True
    monkeypatch.undo()

    # 4. update_session performs atomic partial updates
    s1 = store.update_session(sess["id"], title="Renamed")
    assert s1["title"] == "Renamed" and not s1["is_pinned"]
    s2 = store.update_session(sess["id"], is_pinned=True)
    assert s2["title"] == "Renamed" and s2["is_pinned"] is True
    s3 = store.update_session(sess["id"], is_archived=True)
    assert s3["is_archived"] is True and s3["is_pinned"] is False
    # Pinning an archived session must stay unpinned atomically
    s4 = store.update_session(sess["id"], is_pinned=True)
    assert s4["is_archived"] is True and s4["is_pinned"] is False


# ==================== U1: forge_agent/web/index.html ====================


def test_u1_web_ui_draft_send_reconnect_and_provider_caps() -> None:
    html = (Path(__file__).resolve().parents[1] / "forge_agent" / "web" / "index.html").read_text(
        encoding="utf-8"
    )

    # 1. startNewDraftChat increments sessionLoadSeq & clears attachments/snapshots/handoffs/recovery
    draft_idx = html.index("window.startNewDraftChat =")
    draft_block = html[draft_idx : draft_idx + 1400]
    assert "++state.sessionLoadSeq;" in draft_block
    assert "closeContextBreakdownPopover();" in draft_block
    assert "state.attachedImages = [];" in draft_block
    assert "state.snapshots = [];" in draft_block
    assert "state.handoffs = [];" in draft_block
    assert "state.recovery = null;" in draft_block

    # 2. sendPrompt pins runSid & guards both success and catch paths against mid-POST session switches
    send_idx = html.index("async function sendPrompt(")
    send_block = html[send_idx : send_idx + 3800]
    assert "const runSid = state.activeSessionId;" in send_block
    assert "if (state.activeSessionId !== runSid) return;" in send_block
    assert "listenRun(res.run_id, { runSessionId: runSid });" in send_block

    # 3. listenRun tracks persistedLlmSteps on reattach & guards claimEvent against session switch
    listen_idx = html.index("function listenRun(runId, opts = {})")
    listen_block = html[listen_idx : listen_idx + 5500]
    assert "const persistedLlmSteps = new Set(" in listen_block
    assert "if (state.eventSource !== es || state.activeSessionId !== runSession) return false;" in listen_block
    assert "if (persistedLlmSteps.has(Number(d.step))) return;" in listen_block

    # 4. commitWizardCurrentModelLimitsFromInputs & probeWizardModelLimits preserve capability booleans
    commit_idx = html.index("function commitWizardCurrentModelLimitsFromInputs(")
    commit_block = html[commit_idx : commit_idx + 2200]
    assert "preservedCaps.supportsVision = prev.supportsVision;" in commit_block
    assert "preservedCaps.supportsReasoning = prev.supportsReasoning;" in commit_block
    assert "preservedCaps.supportsTools = prev.supportsTools;" in commit_block
    probe_idx = html.index("async function probeWizardModelLimits()")
    probe_block = html[probe_idx : probe_idx + 2500]
    assert "typeof lim.supportsVision === 'boolean'" in probe_block
    assert "typeof lim.supportsReasoning === 'boolean'" in probe_block
    assert "typeof lim.supportsTools === 'boolean'" in probe_block


# ==================== U2: forge_agent/cli.py ====================


def test_u2_cli_windows_encoding_repl_context_and_ctrl_c_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import forge_agent.cli as cli_mod

    # 1. _configure_windows_console reconfigures GBK stream to UTF-8 so emoji never raise UnicodeEncodeError
    raw_buf = io.BytesIO()
    gbk_stream = io.TextIOWrapper(raw_buf, encoding="gbk", errors="strict")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "stdout", gbk_stream)
    monkeypatch.setattr(sys, "stderr", gbk_stream)
    cli_mod._configure_windows_console()
    assert gbk_stream.encoding.lower().replace("_", "-") == "utf-8"
    assert gbk_stream.errors == "replace"
    gbk_stream.write("📋 Todo ⚠ Warn 🛑 Stop 📚 Skill 🔍 Search ▶ Tool\n")
    gbk_stream.flush()
    assert "Todo" in raw_buf.getvalue().decode("utf-8")

    # 2. REPL /context uses llm base_url + ensure_model_limits & reports custom model window/threshold
    ws = tmp_path / "cli_ws"
    ws.mkdir()
    store = SessionStore(tmp_path / "cli.db")
    sess = store.create_session(workspace=str(ws))
    state = cli_mod._ReplState(session_id=sess["id"], mode="code", workspace=ws)

    custom_url = "https://unit-test-cli-limits.local/v1"
    custom_model = "custom-cli-opaque-model"
    probed_calls: list[tuple[str, str]] = []

    async def _fake_ensure(model: str, *, base_url: str = "", api_key: str = "", **kwargs: Any) -> ModelLimits:
        probed_calls.append((model, base_url))
        lim = ModelLimits(
            model=model,
            base_url=base_url,
            context_window=768_000,
            max_input_tokens=700_000,
            max_output_tokens=32_000,
            source="api_probe",
        )
        get_model_limits_registry().record_probe(base_url, model, lim)
        return lim

    monkeypatch.setattr(cli_mod, "ensure_model_limits", _fake_ensure)

    class _DummyLLM:
        raw_base_url = custom_url
        base_url = custom_url
        api_key = "sk-test"

    should_exit, out = asyncio.run(
        cli_mod.handle_repl_command(
            "/context",
            state=state,
            store=store,
            provider="openai",
            model=custom_model,
            sandbox_mode="local",
            llm=_DummyLLM(),
        )
    )
    assert should_exit is False
    assert probed_calls == [(custom_model, custom_url)]
    assert "window=768000" in out
    assert "api_probe" in out
    assert "420000 tok" in out

    # 3. Ctrl+C (click.Abort / KeyboardInterrupt) during CLI approval cancels cleanly & closes LLM
    from forge_agent.config import Settings

    test_cfg = Settings(
        forge_db_path=str(tmp_path / "cli_run.db"),
        forge_default_workspace=str(ws),
        forge_default_provider="openai",
        forge_default_model="mock-model",
    )
    closed_llm = {"closed": False}

    class _ApprovalTriggerLLM:
        model = "mock-model"
        raw_base_url = ""
        base_url = ""
        api_key = ""

        async def complete(self, messages: Any, tools: Any, **kwargs: Any) -> LLMResponse:
            return LLMResponse(
                content="",
                tool_calls=[
                    ToolCall(
                        id="tc_apr",
                        name="write_file",
                        arguments={"path": "created.txt", "content": "hi\n"},
                    )
                ],
            )

        async def aclose(self) -> None:
            closed_llm["closed"] = True

    def _fake_build_role_clients(self: Any, **kwargs: Any) -> tuple[dict[str, Any], list[Any]]:
        inst = _ApprovalTriggerLLM()
        return {"main": inst}, [inst]

    monkeypatch.setattr(cli_mod, "get_settings", lambda: test_cfg)
    monkeypatch.setattr(
        cli_mod.RuntimeLLMConfig,
        "build_role_clients",
        _fake_build_role_clients,
    )
    monkeypatch.setattr(cli_mod.typer, "prompt", lambda *a, **kw: (_ for _ in ()).throw(click.Abort()))

    rc = asyncio.run(
        cli_mod._run_async(
            prompt="create file",
            workspace=str(ws),
            provider="openai",
            model="mock-model",
            sandbox_mode="local",
            mcp_config=None,
            enable_explorer=False,
            plan_only=False,
            agent_mode="code",
            worktree_name=None,
            resume_session_id=None,
            auto_approve=False,
            headless=False,
            output_format="text",
        )
    )
    assert rc == 130
    assert closed_llm["closed"] is True
    assert not (ws / "created.txt").exists()
    run_store = SessionStore(test_cfg.resolved_db_path())
    sessions_all = run_store.list_sessions()
    assert len(sessions_all) == 1
    aprs = run_store.list_approval_requests(sessions_all[0]["id"])
    assert len(aprs) == 1
    assert aprs[0]["status"] == "cancelled"
