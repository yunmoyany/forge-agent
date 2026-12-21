import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.storage.store import SessionStore


def test_historical_checklist(tmp_path):
    store = SessionStore(tmp_path / "test.db")
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.append_message(sid, "user", "one")
    first = [{"id": "a", "content": "fix", "status": "pending"}]
    store.set_todos(sid, first)
    store.append_message(sid, "assistant", "two")
    store.set_todos(sid, [{**first[0], "status": "completed"}])
    fork = store.fork_session(sid, 1)
    assert fork["todos"] == first
    assert store.get_todos(sid)[0]["status"] == "completed"
    store.rewind_session(sid, 1)
    assert store.get_todos(sid) == first
    store.set_todos(sid, [])
    assert store.get_todos(fork["id"]) == first


def test_restart_reports_interruption_and_claims_queue_once(tmp_path):
    cfg = Settings(forge_db_path=str(tmp_path / "test.db"))
    store = SessionStore(cfg.resolved_db_path())
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.begin_run(sid, "run1", "edit")
    store.record_progress(sid, "run1", "approval_required", 3, "edit_file")
    assert not store.run_progress(sid, "run1")["interrupted"]
    item = store.queue_prompt(sid, "next")
    with TestClient(create_app(cfg), base_url="http://127.0.0.1:8000") as client:
        data = client.get("/api/sessions/" + sid).json()
        assert data["progress"]["interrupted"] and data["progress"]["step"] == 3
        assert data["progress"]["tool"] == "edit_file"
        assert not data["pending_approvals"] and not data["active_run_id"]
        assert data["queue"] == [{"id": item, "prompt": "next"}]
        store.begin_run(sid, "run2", "next", item)
        with pytest.raises(ValueError):
            store.begin_run(sid, "run3", "next", item)
        assert store.run_progress(sid)["run_id"] == "run2"
        assert not store.queued_prompts(sid)
