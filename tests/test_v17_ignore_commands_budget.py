"""Offline unit & API tests for ForgeAgent v0.17.0:
- `.gitignore` + `.forgeignore` unified WorkspaceIgnore across RepoMap, glob_files, grep_search & Web API
- Custom Slash Prompt Commands (`.forge/commands/*.md` + `$ARGUMENTS` + REST CRUD)
- Task-level USD Cost Budget Guardrail (`max_cost_usd`) & Global Usage Telemetry (`GET /api/usage/summary`)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.commands import SlashCommandRegistry
from forge_agent.core.ignore import WorkspaceIgnore, iter_workspace_files
from forge_agent.core.llm import LLMClient, LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.repomap import build_repo_map
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


@pytest.mark.asyncio
async def test_gitignore_and_forgeignore_across_repomap_and_tools(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("*.log\ngenerated/\n!important.log\n", encoding="utf-8")
    (tmp_path / ".forgeignore").write_text("vendor/\n*.snap\n", encoding="utf-8")

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "core.py").write_text("def core_logic():\n    return 42\n", encoding="utf-8")
    (tmp_path / "debug.log").write_text("noise\n", encoding="utf-8")
    (tmp_path / "important.log").write_text("keep_me\n", encoding="utf-8")
    (tmp_path / "ui.snap").write_text("snapshot\n", encoding="utf-8")

    (tmp_path / "generated").mkdir()
    (tmp_path / "generated" / "gen.py").write_text("def generated_fn():\n    pass\n", encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "lib.py").write_text("def vendor_fn():\n    pass\n", encoding="utf-8")

    matcher = WorkspaceIgnore(tmp_path)
    assert matcher.is_ignored("debug.log") is True
    assert matcher.is_ignored("important.log") is False
    assert matcher.is_ignored("generated/gen.py") is True
    assert matcher.is_ignored("vendor/lib.py") is True
    assert matcher.is_ignored("ui.snap") is True
    assert matcher.is_ignored("src/core.py") is False

    yielded = [rel for rel, _ in iter_workspace_files(tmp_path)]
    assert "src/core.py" in yielded
    assert "important.log" in yielded
    assert "debug.log" not in yielded
    assert "generated/gen.py" not in yielded
    assert "vendor/lib.py" not in yielded

    # RepoMap must exclude ignored directories
    rm = build_repo_map(tmp_path)
    assert "core_logic" in rm.text
    assert "generated_fn" not in rm.text
    assert "vendor_fn" not in rm.text

    # Built-in glob_files & grep_search must also respect .gitignore / .forgeignore
    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")
    glob_res = await reg.execute("glob_files", {"pattern": "*.py"}, ctx)
    assert "src/core.py" in glob_res.output
    assert "generated/gen.py" not in glob_res.output
    assert "vendor/lib.py" not in glob_res.output

    grep_res = await reg.execute("grep_search", {"pattern": "def "}, ctx)
    assert "core_logic" in grep_res.output
    assert "generated_fn" not in grep_res.output
    assert "vendor_fn" not in grep_res.output


def test_custom_slash_commands_registry_and_api(tmp_path: Path) -> None:
    reg = SlashCommandRegistry(tmp_path)
    builtins = {c.name for c in reg.list_commands()}
    assert {"review", "fix-tests", "explain"}.issubset(builtins)

    saved = reg.save_command(
        "audit-sql",
        "Check SQL queries for injection risks",
        "Inspect $ARGUMENTS for raw SQL string concatenation.",
    )
    assert saved.source == "workspace"
    assert saved.takes_arguments is True
    assert saved.expand("db/queries.py") == "Inspect db/queries.py for raw SQL string concatenation."

    cfg = Settings(
        forge_db_path=str(tmp_path / "cmd.db"),
        forge_provider="openai",
        forge_model="deepseek-chat",
    )
    client = TestClient(create_app(cfg))

    r_list = client.get("/api/commands", params={"workspace": str(tmp_path)})
    assert r_list.status_code == 200
    names = [c["name"] for c in r_list.json()["commands"]]
    assert "audit-sql" in names

    r_post = client.post(
        "/api/commands",
        json={
            "name": "pr-notes",
            "description": "Generate PR summary",
            "template": "Summarize changes for $ARGUMENTS",
            "workspace": str(tmp_path),
        },
    )
    assert r_post.status_code == 200
    assert r_post.json()["command"]["cmd"] == "/pr-notes"

    r_del = client.delete("/api/commands/pr-notes", params={"workspace": str(tmp_path)})
    assert r_del.status_code == 200
    assert client.delete("/api/commands/pr-notes", params={"workspace": str(tmp_path)}).status_code == 404


class _ExpensiveLoopLLM(LLMClient):
    model = "gpt-4o"

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta=None,
    ) -> LLMResponse:
        # High prompt+completion tokens -> estimated cost > $0.02 per step on gpt-4o pricing
        return LLMResponse(
            content="Calling read_file repeatedly.",
            tool_calls=[ToolCall(id="tc_cost", name="glob_files", arguments={"pattern": "*.py"})],
            prompt_tokens=8000,
            completion_tokens=1000,
            cached_tokens=2000,
        )


@pytest.mark.asyncio
async def test_cost_budget_guardrail_and_global_usage_summary(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    store = SessionStore(tmp_path / "budget.db")
    sess = store.create_session(title="Budget Test", workspace=str(tmp_path), model="gpt-4o")

    harness = AgentHarness(
        llm=_ExpensiveLoopLLM(),
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        max_steps=5,
        max_token_budget=500_000,
        max_cost_usd=0.01,
    )
    res = await harness.run(session_id=sess["id"], user_input="Explore everything")
    assert res.status == "budget_exceeded"
    assert "cost budget exceeded" in res.final_answer
    assert 1 <= res.steps < 5
    assert res.estimated_cost_usd >= 0.01

    traces = store.get_traces(sess["id"])
    assert any(t["kind"] == "guard" and t["name"] == "budget_guardrail" for t in traces)

    # Verify global usage summary across SQLite and REST API
    summary = store.get_global_usage_summary()
    assert summary["total_sessions"] == 1
    assert summary["llm_calls"] == res.steps
    assert summary["total_tokens"] == res.total_tokens
    assert summary["cached_tokens"] == res.cached_tokens
    assert summary["estimated_cost_usd"] >= 0.01
    assert summary["by_model"] and summary["by_model"][0]["model"] == "gpt-4o"

    cfg = Settings(forge_db_path=str(tmp_path / "budget.db"), forge_provider="openai")
    client = TestClient(create_app(cfg))
    resp = client.get("/api/usage/summary")
    assert resp.status_code == 200
    assert resp.json()["total_tokens"] == res.total_tokens
