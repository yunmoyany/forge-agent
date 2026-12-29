"""Delivery gates, durable usage and draft recovery without a model provider."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.recipes import parse_recipe_yaml, run_recipe
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore


class Script:
    model = "gpt-4o"

    def __init__(self, *responses):
        self.responses = iter(responses)

    async def complete(self, *args, **kwargs):
        return next(self.responses)


def test_ledger_and_drafts(tmp_path):
    store = SessionStore(tmp_path / "test.db")
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.add_trace(sid, "run", 1, "llm", "ask", "ok", prompt_tokens=1000, metadata={"cost_usd": .005})
    qid = store.queue_prompt(sid, "unsent")
    store.rewind_session(sid, 0)
    assert store.queued_prompts(sid) == []
    assert store.drafts(sid) == [{"id": qid, "prompt": "unsent"}]
    with pytest.raises(ValueError):
        store.begin_run(sid, "again", "unsent", qid)
    assert store.dequeue(sid, qid)
    assert store.get_session_stats(sid)["total_tokens"] == 0
    store.delete_session(sid)
    assert store.get_global_usage_summary()["estimated_cost_usd"] == .005
    assert store.get_global_usage_summary()["total_tokens"] == 1000


def test_upgrade_and_clear_once(tmp_path):
    db = tmp_path / "old.db"
    store = SessionStore(db)
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.add_trace(sid, "run", 1, "llm", "ask", "ok", prompt_tokens=42, metadata={"cost_usd": .01})
    store.queue_prompt(sid, "waiting")
    with store._connect() as conn:
        conn.execute("DROP TABLE usage_ledger")
        conn.execute("DROP TABLE store_migrations")
        conn.execute("ALTER TABLE prompt_queue DROP COLUMN draft")
        conn.execute("ALTER TABLE run_progress DROP COLUMN revision")
    store = SessionStore(db)
    assert store.queued_prompts(sid)[0]["prompt"] == "waiting"
    assert SessionStore(db).get_global_usage_summary()["total_tokens"] == 42
    assert store.clear_usage() == 1
    assert SessionStore(db).get_global_usage_summary()["total_tokens"] == 0
    assert store.get_session_stats(sid)["estimated_cost_usd"] == .01
    store.add_trace(sid, "run", 2, "llm", "ask", "ok", prompt_tokens=2)
    assert store.get_global_usage_summary()["total_tokens"] == 2


@pytest.mark.parametrize("condition,expected", [
    ("require_verification: true", "not_verified"),
    ("required_task_ids: [missing]", "pending"),
    ("", "pending"),
])
async def test_recipe_cannot_advance(tmp_path, condition, expected):
    recipe = parse_recipe_yaml("name: gate\nsteps:\n  - prompt: fix\n    " + condition + "\n  - prompt: publish")
    cfg = Settings(forge_db_path=str(tmp_path / "recipe.db"))
    tasks = [{"id": "a", "content": "test", "status": "pending"}]
    responses = [] if condition else [LLMResponse("", [ToolCall("t", "todo_write", {"todos": tasks})])]
    result = await run_recipe(recipe, params={}, cfg=cfg, llm=Script(*responses, LLMResponse("done")),
                              sandbox=LocalSandbox(tmp_path), store=SessionStore(cfg.resolved_db_path()))
    assert result.status == "failed" and len(result.step_outcomes) == 1
    assert result.step_outcomes[0].acceptance == expected


async def test_mutating_verifier_cannot_certify(tmp_path):
    hooks = PostHookStore(tmp_path / ".forge" / "hooks.json")
    hooks.add_hook(name="write", matcher="*", event="Stop", command='python -c "open(\'a.py\', \'w\').close()"')
    results = await PostToolHookRunner(hooks).run_stop_hooks(
        workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path))
    assert results[0].passed and not results[-1].passed


def test_version_bound_evidence_and_manual_recheck(tmp_path):
    cfg = Settings(forge_db_path=str(tmp_path / "test.db"))
    ws = tmp_path / "source"
    ws.mkdir()
    target = ws / "result.txt"
    target.write_text("before")
    app = create_app(cfg)
    sid = app.state.store.create_session(workspace=str(ws), model="gpt-4o")["id"]
    path = f"/api/sessions/{sid}"
    hooks = PostHookStore(tmp_path / "hooks.json")
    hooks.add_hook(name="fixed", matcher="*", event="Stop",
                   command="""python -c "assert open('result.txt').read() == 'fixed'" """)
    script = Script(LLMResponse("", [ToolCall("e", "write_file", {"path": "result.txt", "content": "fixed"})]),
                    LLMResponse("done"))
    with TestClient(app, base_url="http://127.0.0.1:8000") as client, patch.object(
        app.state.llm_config, "build_role_clients", return_value=({"main": script}, [script])
    ) as build:
        resp = client.post(path + "/runs", json={"prompt": "fix", "require_approval_for_edits": False,
                                                  "require_verification": True, "permission_mode": "auto"})
        rid = resp.json()["run_id"]
        client.get(f"/api/runs/{rid}/events").raise_for_status()
        original = client.get(path).json()["progress"]
        assert original["current_acceptance"] == "verified" and original["revision"]
        (ws / "new.txt").write_text("additional change")
        assert client.get(path + "?light=1").json()["progress"]["current_acceptance"] == "stale"
        assert client.post(path + "/reverify").json()["acceptance"] == "verified"
        client.post(path + f"/runs/{rid}/rollback").raise_for_status()
        updated = client.get(path).json()["progress"]
        assert updated["acceptance"] == "verified" and updated["current_acceptance"] == "stale"
        assert client.post(path + "/reverify").json()["acceptance"] == "failed"
        assert build.call_count == 1
