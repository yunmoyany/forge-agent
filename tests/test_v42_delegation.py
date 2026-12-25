"""Prerequisites, worker limits and independent verification in the active tree."""

import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.subagent import build_worker_subagent_tool
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_todo_write_tool
from forge_agent.tools.registry import ToolContext


def setup_tasks(root):
    store = SessionStore(root / "tasks.db")
    sid = store.create_session(workspace=str(root))["id"]
    store.set_todos(sid, [
        {"id": "build", "content": "Build", "status": "pending"},
        {"id": "test", "content": "Test", "status": "pending", "depends_on": ["build"]},
    ])
    return store, ToolContext(root, LocalSandbox(root), sid, "run")


@pytest.mark.parametrize("kind", ["cycle", "missing", "duplicate", "premature"])
async def test_reject_invalid_graph_without_mutation(tmp_path, kind):
    store, ctx = setup_tasks(tmp_path)
    original = store.get_todos(ctx.session_id)
    proposed = store.get_todos(ctx.session_id)
    if kind == "cycle":
        proposed[0]["depends_on"] = ["test"]
    elif kind == "missing":
        proposed[0]["depends_on"] = ["missing"]
    elif kind == "duplicate":
        proposed[1]["id"] = "build"
    else:
        proposed[1]["status"] = "in_progress"
    result = await build_todo_write_tool(store).handler({"todos": proposed}, ctx)
    assert result.is_error
    assert store.get_todos(ctx.session_id) == original


async def test_only_ready_tasks_reach_worker(tmp_path):
    store, ctx = setup_tasks(tmp_path)
    llm = AsyncMock()
    llm.model = "stub"
    llm.complete.return_value = LLMResponse("done", model="stub")
    worker = build_worker_subagent_tool(llm, ctx.sandbox, store=store)
    args = {"task_id": "test", "task": "Run tests"}
    blocked = await worker.handler(args, ctx)
    assert blocked.is_error and blocked.metadata["status"] == "blocked"
    todos = store.get_todos(ctx.session_id)
    todos[0]["status"] = "completed"
    store.set_todos(ctx.session_id, todos)
    no_checks = await worker.handler({**args, "require_verification": True}, ctx)
    assert no_checks.is_error
    llm.complete.assert_not_called()
    accepted = await worker.handler(args, ctx)
    assert not accepted.is_error and accepted.metadata["status"] == "reported"
    assert store.get_todos(ctx.session_id)[1]["status"] == "pending"


@pytest.mark.parametrize("success", [True, False])
async def test_verification_runs_on_worker_tree_not_parent(tmp_path, success):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "file.txt").write_text("original", encoding="utf-8")
    for cmd in (["init"], ["add", "file.txt"],
                ["-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-m", "initial"]):
        subprocess.run(["git", *cmd], cwd=root, check=True, capture_output=True)
    hooks = PostHookStore(tmp_path / "hooks.json")
    hooks.add_hook(name="content", matcher="*", event="Stop",
                   command="""python -c "from pathlib import Path; assert Path('file.txt').read_text() == 'fixed'" """)
    sandbox = LocalSandbox(root)
    llm = AsyncMock()
    llm.model = "stub"
    edit = ToolCall("t", "write_file", {"path": "file.txt", "content": "fixed" if success else "wrong"})
    llm.complete.side_effect = [LLMResponse("", [edit]), LLMResponse("I verified everything.")]
    worker = build_worker_subagent_tool(llm, sandbox, post_hooks=PostToolHookRunner(hooks))
    ctx = ToolContext(root, sandbox, "s", "r")
    result = await worker.handler({"task": "fix", "require_verification": True, "use_worktree": True}, ctx)
    assert result.is_error != success
    assert result.metadata["status"] == ("verified" if success else "verification_failed")
    assert result.metadata["verification"][0]["passed"] == success
    assert Path(result.metadata["worktree_path"]) != root
    assert (root / "file.txt").read_text(encoding="utf-8") == "original"


@pytest.mark.parametrize("reason,tokens,status", [("length", 1, "incomplete"), ("stop", 100, "budget_exceeded")])
async def test_worker_stops_before_partial_edits(tmp_path, reason, tokens, status):
    sandbox = LocalSandbox(tmp_path)
    llm = AsyncMock()
    llm.model = "stub"
    call = ToolCall("t", "write_file", {"path": "partial", "content": "x"})
    llm.complete.return_value = LLMResponse("", [call], prompt_tokens=tokens, finish_reason=reason)
    worker = build_worker_subagent_tool(llm, sandbox, max_token_budget=100)
    result = await worker.handler({"task": "test"}, ToolContext(tmp_path, sandbox, "s", "r"))
    assert result.is_error and result.metadata["status"] == status
    if reason == "length":
        # Allows 1 bounded recovery retry on output-truncated tool calls while NEVER executing the partial edit
        assert llm.complete.await_count == 2
    else:
        llm.complete.assert_awaited_once()
    assert not (tmp_path / "partial").exists()
