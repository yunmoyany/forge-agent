import subprocess

import pytest

from forge_agent.core.checkpoints import file_version, rollback_run_checkpoints
from forge_agent.sandbox.worktree import create_worktree, remove_worktree
from forge_agent.storage.store import SessionStore


def test_batch_preflight_and_undo(tmp_path):
    store = SessionStore(tmp_path / "test.db")
    sid = store.create_session(workspace=str(tmp_path))["id"]
    for name in ("first", "second"):
        (tmp_path / name).write_bytes(b"agent")
        store.record_file_checkpoint(session_id=sid, run_id="test", step=1, tool_name="edit_file",
                                     rel_path=name, existed=name == "second",
                                     before_content="base" if name == "second" else None,
                                     after_version=file_version(tmp_path, name))
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.write_bytes(b"later edit")
    with pytest.raises(ValueError, match="first"):
        rollback_run_checkpoints(store, tmp_path, sid, "test")
    assert first.read_bytes() == b"later edit" and second.read_bytes() == b"agent"
    assert not any(cp["rolled_back"] for cp in store.list_checkpoints(sid))
    first.write_bytes(b"agent")
    results = rollback_run_checkpoints(store, tmp_path, sid, "test")
    assert not first.exists() and second.read_bytes() == b"base"
    rollback_run_checkpoints(store, tmp_path, sid, results[0]["undo_run_id"])
    assert first.read_bytes() == second.read_bytes() == b"agent"


@pytest.mark.asyncio
async def test_protect_dirty_worktree(tmp_path):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init")
    git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "--allow-empty", "-m", "init")
    wt = await create_worktree(tmp_path, "dirty")
    draft = tmp_path / ".forge/worktrees/dirty/draft.txt"
    draft.write_bytes(b"keep")
    with pytest.raises(ValueError, match="draft"):
        await remove_worktree(tmp_path, wt.path)
    git("-C", wt.path, "add", "draft.txt")
    with pytest.raises(ValueError, match="draft"):
        await remove_worktree(tmp_path, wt.path)
    assert draft.read_bytes() == b"keep"
