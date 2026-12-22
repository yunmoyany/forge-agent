import asyncio
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.checkpoints import file_version
from forge_agent.core.shadow_git import capture_workspace_snapshot
from forge_agent.sandbox.worktree import create_worktree, remove_worktree


def test_review_protects_later_changes_and_can_undo(tmp_path):
    ws = tmp_path / "work"
    ws.mkdir()
    app = create_app(Settings(forge_db_path=str(tmp_path / "review.db")))
    store = app.state.store
    sid = store.create_session(workspace=str(ws))["id"]
    for name in ("file.txt", "deleted.txt", "later.txt"):
        (ws / name).write_bytes(b"original")
    before = asyncio.run(capture_workspace_snapshot(ws))
    (ws / "deleted.txt").unlink()
    for name in ("file.txt", "new.txt", "later.txt"):
        (ws / name).write_bytes(b"agent change")
    after = asyncio.run(capture_workspace_snapshot(ws))
    for name in ("draft.txt", "later.txt"):
        (ws / name).write_bytes(b"personal work")
    base = f"/api/sessions/{sid}/snapshots/"
    args = dict(session_id=sid, run_id="r", step=1, trigger_tool="run_bash", label="test", tree_sha=before)
    snap = store.record_workspace_snapshot(**args, after_tree=after)
    legacy = store.record_workspace_snapshot(**args)
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        def preview(item):
            return client.get(base + item + "/preview").json()

        def restore(item, plan, paths):
            return client.post(base + item + "/restore", json={"preview_id": plan["preview_id"], "paths": paths})

        assert all(f["protected"] for f in preview(legacy["id"])["files"])
        key = snap["id"]
        plan = preview(key)
        assert {x["path"] for x in plan["files"] if x["protected"]} == {"draft.txt", "later.txt"}
        assert restore(key, plan, ["later.txt", "file.txt"]).status_code == 409
        (ws / "draft.txt").write_bytes(b"new notes")
        assert restore(key, plan, ["file.txt"]).status_code == 409
        assert (ws / "file.txt").read_bytes() == b"agent change"
        first = restore(key, preview(key), ["file.txt"]).json()
        assert first["remaining"] == 2
        assert (ws / "file.txt").read_bytes() == b"original"
        assert (ws / "new.txt").is_file()
        second = restore(key, preview(key), ["new.txt", "deleted.txt"]).json()
        assert not (ws / "new.txt").exists()
        assert (ws / "deleted.txt").read_bytes() == b"original"
        undo = second["undo_id"]
        assert restore(undo, preview(undo), ["new.txt", "deleted.txt"]).status_code == 200
        assert (ws / "new.txt").read_bytes() == b"agent change"
        assert not (ws / "deleted.txt").exists()
        assert (ws / "later.txt").read_bytes() == b"personal work"
        assert (ws / "draft.txt").read_bytes() == b"new notes"


def test_undo_entry_is_not_a_new_diff_base(tmp_path):
    app = create_app(Settings(forge_db_path=str(tmp_path / "data.db")))
    store = app.state.store
    sid = store.create_session(workspace=str(tmp_path))["id"]
    (tmp_path / "demo").write_bytes(b"edit")
    cp = store.record_file_checkpoint(session_id=sid, run_id="r", step=1, tool_name="write_file",
                                      rel_path="demo", existed=True, before_content="base",
                                      after_version=file_version(tmp_path, "demo"))
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        resp = client.post(f"/api/sessions/{sid}/checkpoints/{cp['id']}/rollback")
        assert resp.status_code == 200
        view = client.get("/api/workspace/diff", params={"workspace": str(tmp_path), "session_id": sid})
        assert view.json()["files"] == []


async def test_reused_name_starts_from_current_commit(tmp_path):
    def git(*cmd):
        return subprocess.check_output(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                                        *cmd], cwd=tmp_path, text=True).strip()

    git("init")
    (tmp_path / "state").write_bytes(b"one")
    git("add", "state")
    git("commit", "-m", "first")
    first = await create_worktree(tmp_path, "sample")
    await remove_worktree(tmp_path, first.path)
    (tmp_path / "state").write_bytes(b"two")
    git("commit", "-am", "second")
    second = await create_worktree(tmp_path, "sample")
    assert second.branch != first.branch
    assert git("show", first.branch + ":state") == "one"
    assert (Path(second.path) / "state").read_bytes() == b"two"
