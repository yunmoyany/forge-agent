"""ForgeAgent v0.20.0 tests: LSP/static diagnostics, warm persistent DockerSandbox,
multi-mode profiles (Code/Plan/Debug/Ask + custom), path/keyword-scoped rules,
and MCP Resources & Prompts over real stdio JSON-RPC 2.0 + FastAPI endpoints.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.diagnostics import analyze_python_ast, run_diagnostics
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.post_hooks import PostToolHookRunner
from forge_agent.core.rules import ScopedRuleRegistry
from forge_agent.eval.grader import grade_submission
from forge_agent.eval.tasks import get_tasks
from forge_agent.mcp.client import MCPServerConfig, StdioMCPClient
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox import DockerSandbox, DockerSandboxPool, LocalSandbox, create_sandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_DEMO_SERVER = REPO_ROOT / "examples" / "mcp_demo_server.py"


# ---------------------------------------------------------------------------
# 1. Static / LSP Diagnostics + PostToolUse auto-feedback
# ---------------------------------------------------------------------------


async def test_diagnostics_ast_undefined_name_and_post_hook(tmp_path: Path) -> None:
    bad_file = tmp_path / "calc.py"
    bad_file.write_text(
        "def compute(x: int) -> int:\n"
        "    return x + missing_var\n",
        encoding="utf-8",
    )
    items = analyze_python_ast("calc.py", bad_file.read_text(encoding="utf-8"))
    assert len(items) == 1
    assert items[0].code == "F821"
    assert items[0].line == 2
    assert "missing_var" in items[0].message

    report = await run_diagnostics(tmp_path, rel_path="calc.py", use_external=False)
    assert report.error_count == 1
    assert "calc.py:2" in report.format_text()

    # Built-in lsp_diagnostics tool returns formatted report
    reg = build_default_registry()
    ctx = ToolContext(
        workspace_root=tmp_path,
        sandbox=LocalSandbox(tmp_path),
        session_id="s_diag",
        run_id="r_diag",
    )
    tool_res = await reg.execute("lsp_diagnostics", {"path": "calc.py"}, ctx)
    assert not tool_res.is_error
    assert "missing_var" in tool_res.output
    assert tool_res.metadata["error_count"] >= 1

    # PostToolHookRunner surfaces static diagnostics right after edit_file
    runner = PostToolHookRunner(enable_builtin_syntax=True, enable_static_diagnostics=True)
    post_results = await runner.run(
        tool_name="edit_file",
        arguments={"path": "calc.py"},
        is_error=False,
        workspace_root=tmp_path,
        sandbox=LocalSandbox(tmp_path),
    )
    assert any(not r.passed and "missing_var" in r.message for r in post_results)


# ---------------------------------------------------------------------------
# 2. Warm Persistent DockerSandbox & Session Pool
# ---------------------------------------------------------------------------


async def test_warm_docker_sandbox_lifecycle_and_pool(tmp_path: Path, monkeypatch) -> None:
    recorded_cmds: list[list[str]] = []

    class _FakeProc:
        def __init__(self, args: list[str]) -> None:
            self.args = args
            self.returncode = 0
            self.stdout = None
            self.stderr = None

        async def communicate(self) -> tuple[bytes, bytes]:
            return (b"ok\n", b"")

        async def wait(self) -> int:
            return 0

        def kill(self) -> None:
            pass

    async def _fake_exec(*args: str, **kwargs: Any) -> _FakeProc:
        recorded_cmds.append(list(args))
        return _FakeProc(list(args))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)

    pool = DockerSandboxPool(idle_timeout_sec=60)
    sb1 = create_sandbox("docker", str(tmp_path), "python:3.12-slim", session_id="sess_abc", docker_pool=pool)
    sb2 = create_sandbox("docker", str(tmp_path), "python:3.12-slim", session_id="sess_abc", docker_pool=pool)
    assert sb1 is sb2
    assert isinstance(sb1, DockerSandbox)
    assert sb1.persistent is True

    # First command starts container (`docker run -d`) then executes (`docker exec`)
    r1 = await sb1.run_command("python -V")
    assert r1.exit_code == 0
    assert sb1.is_running is True
    # Second command reuses warm container directly (`docker exec` only — no second `docker run -d`)
    r2 = await sb1.run_command("pytest -q")
    assert r2.exit_code == 0

    run_d_calls = [c for c in recorded_cmds if len(c) >= 3 and c[0] == "docker" and c[1] == "run" and "-d" in c]
    exec_calls = [c for c in recorded_cmds if len(c) >= 2 and c[0] == "docker" and c[1] == "exec"]
    assert len(run_d_calls) == 1
    assert "--network=none" in run_d_calls[0]
    assert "--cap-drop=ALL" in run_d_calls[0]
    assert len(exec_calls) == 2

    # Idle reclamation tears down container via `docker rm -f`
    reclaimed = await pool.cleanup_idle(now=sb1.last_used_at + 120.0)
    assert reclaimed == ["sess_abc"]
    assert sb1.is_running is False
    assert any(c[:3] == ["docker", "rm", "-f"] and sb1.container_name in c for c in recorded_cmds)


# ---------------------------------------------------------------------------
# 3. Multi-Mode Profiles (Code / Plan / Debug / Ask + Custom `.forge/modes.json`)
# ---------------------------------------------------------------------------


def test_modes_builtin_custom_and_hook_enforcement(tmp_path: Path) -> None:
    reg = ModeRegistry(tmp_path)
    ids = [m.id for m in reg.list_modes()]
    assert ids[:4] == ["code", "plan", "debug", "ask"]
    assert reg.get("ask").read_only is True
    assert reg.get("debug").read_only is False
    assert "DEBUG" in reg.get("debug").system_prompt

    saved = reg.save_custom_mode(
        mode_id="auditor",
        label="Auditor",
        description="Read-only security reviewer without web_fetch",
        system_prompt="[Execution Mode: AUDITOR] Audit security strictly.",
        read_only=True,
        denied_tools=["web_fetch"],
    )
    assert saved.id == "auditor"
    assert reg.get("auditor").denied_tools == ("web_fetch",)

    # Assemble harness with custom mode -> blocks edits and denied_tools
    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "modes.db"))
    store = SessionStore(tmp_path / "modes.db")

    class _DummyLLM:
        model = "dummy"

        async def complete(self, *args: Any, **kwargs: Any) -> LLMResponse:
            return LLMResponse(content="done")

    harness, _ = assemble_harness(
        cfg=cfg,
        llm=_DummyLLM(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=ApprovalManager(),
        agent_mode="auditor",
    )
    assert harness.hooks.evaluate_pre_tool("edit_file", {"path": "a.py"}).action == HookAction.DENY
    assert harness.hooks.evaluate_pre_tool("web_fetch", {"url": "https://example.com"}).action == HookAction.DENY
    assert harness.hooks.evaluate_pre_tool("lsp_diagnostics", {"path": "a.py"}).action == HookAction.ALLOW
    assert "AUDITOR" in harness.context.mode_prompt

    assert reg.delete_custom_mode("auditor") is True


# ---------------------------------------------------------------------------
# 4. Path/Keyword Scoped Rules (`.forge/rules/*.md`) with KV-Cache Preservation
# ---------------------------------------------------------------------------


async def test_scoped_rules_matching_and_tail_injection(tmp_path: Path) -> None:
    rules = ScopedRuleRegistry(tmp_path)
    rules.save_rule(
        name="always-style",
        description="Always applied style",
        body="Always write type annotations.",
        always_apply=True,
    )
    rules.save_rule(
        name="sql-safety",
        description="SQL migration guard",
        body="Never use DROP TABLE without backup.",
        globs=["**/*.sql"],
        keywords=["migration"],
        always_apply=False,
    )
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "init.sql").write_text("SELECT 1;\n", encoding="utf-8")

    # Unrelated prompt & file should NOT trigger conditional sql-safety rule
    assert rules.match_conditional(prompt="fix python typo", file_paths=["app.py"]) == []
    # Matching keyword triggers rule
    assert [r.name for r in rules.match_conditional(prompt="review migration script")] == ["sql-safety"]
    # Matching glob triggers rule
    assert [r.name for r in rules.match_conditional(prompt="inspect", file_paths=["db/init.sql"])] == ["sql-safety"]

    # End-to-end inside AgentHarness: step 1 reads db/init.sql -> step 2 receives sql-safety at tail
    # while frozen prefix (messages[1]) stays byte-identical across steps (KV-Cache safe!)
    captured_calls: list[list[dict[str, Any]]] = []

    class _RuleProbeLLM:
        model = "probe-v1"

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            on_delta: Any = None,
            on_reasoning_delta: Any = None,
        ) -> LLMResponse:
            captured_calls.append(messages)
            if len(captured_calls) == 1:
                return LLMResponse(
                    content="Reading SQL file.",
                    tool_calls=[ToolCall(id="tc_1", name="read_file", arguments={"path": "db/init.sql"})],
                    model=self.model,
                )
            return LLMResponse(content="Checked SQL safely.", model=self.model)

    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "rules.db"))
    store = SessionStore(tmp_path / "rules.db")
    sess = store.create_session(workspace=str(tmp_path), title="rules-test")
    harness, _ = assemble_harness(
        cfg=cfg,
        llm=_RuleProbeLLM(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=ApprovalManager(),
        require_approval_for_edits=False,
    )
    res = await harness.run(session_id=sess["id"], user_input="Inspect the database init script")
    assert res.status == "completed"
    assert len(captured_calls) == 2

    # Frozen prefix (index 0 and index 1) includes always-style and is byte-identical across step 1 & step 2!
    assert "Always write type annotations." in captured_calls[0][1]["content"]
    assert captured_calls[0][1]["content"] == captured_calls[1][1]["content"]
    # Step 1 did NOT yet touch db/init.sql, so sql-safety was not injected
    assert not any("Never use DROP TABLE" in str(m.get("content", "")) for m in captured_calls[0])
    # Step 2 touched db/init.sql -> sql-safety is injected at the tail!
    assert "Never use DROP TABLE" in str(captured_calls[1][-1]["content"])


# ---------------------------------------------------------------------------
# 5. MCP Resources & Prompts + REST APIs + Hardened Grader Unresolved Path
# ---------------------------------------------------------------------------


async def test_mcp_resources_prompts_and_v20_apis(tmp_path: Path) -> None:
    manager = MCPManager()
    try:
        cfg = MCPServerConfig(
            name="demo_v20",
            transport="stdio",
            command=sys.executable,
            args=[str(MCP_DEMO_SERVER)],
            cwd=str(REPO_ROOT),
        )
        await manager.connect_server(cfg)
        resources = manager.list_resources()
        prompts = manager.list_prompts()
        assert len(resources) == 1
        assert resources[0].uri == "forge://demo/architecture"
        assert len(prompts) == 1
        assert prompts[0].slash_name == "mcp__demo_v20__security_audit"

        res_text = await manager.read_resource("demo_v20", "forge://demo/architecture")
        assert "Forge Demo Architecture" in res_text

        prompt_text = await manager.get_prompt("demo_v20", "security_audit", {"target": "auth.py"})
        assert "auth.py" in prompt_text

        # Mounted registry exposes read-only `mcp_read_resource` tool
        reg = build_default_registry()
        mounted = manager.mount_into_registry(reg)
        assert "mcp_read_resource" in mounted
        ctx = ToolContext(
            workspace_root=tmp_path,
            sandbox=LocalSandbox(tmp_path),
            session_id="s1",
            run_id="r1",
        )
        tool_out = await reg.execute("mcp_read_resource", {"uri": "forge://demo/architecture"}, ctx)
        assert not tool_out.is_error
        assert "MCP Tools, Resources, and Prompts" in tool_out.output
    finally:
        await manager.close_all()

    # FastAPI endpoints for modes, rules, diagnostics, and MCP resources/prompts
    (tmp_path / "buggy.py").write_text("def f():\n    return undef_sym\n", encoding="utf-8")
    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "api.db")))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Diagnostics API
        d_resp = await client.get("/api/workspace/diagnostics", params={"workspace": str(tmp_path), "path": "buggy.py"})
        assert d_resp.status_code == 200
        assert d_resp.json()["report"]["error_count"] >= 1

        # Modes API
        m_resp = await client.get("/api/modes", params={"workspace": str(tmp_path)})
        assert m_resp.status_code == 200
        assert [m["id"] for m in m_resp.json()["modes"]][:4] == ["code", "plan", "debug", "ask"]

        # Scoped Rules API
        r_save = await client.post(
            "/api/workspace/rules",
            json={
                "workspace": str(tmp_path),
                "name": "py-guard",
                "description": "Python rule",
                "body": "Keep functions pure.",
                "globs": ["*.py"],
            },
        )
        assert r_save.status_code == 200
        r_list = await client.get("/api/workspace/rules", params={"workspace": str(tmp_path)})
        assert len(r_list.json()["rules"]) == 1

        # Connect MCP demo via app state & verify /api/mcp/resources, /api/mcp/prompts, /api/commands
        await app.state.mcp_manager.connect_server(
            MCPServerConfig(
                name="demo_api",
                transport="stdio",
                command=sys.executable,
                args=[str(MCP_DEMO_SERVER)],
                cwd=str(REPO_ROOT),
            )
        )
        try:
            res_list = await client.get("/api/mcp/resources")
            assert len(res_list.json()["resources"]) == 1
            res_read = await client.post(
                "/api/mcp/resources/read",
                json={"server": "demo_api", "uri": "forge://demo/architecture"},
            )
            assert res_read.status_code == 200
            assert "Forge Demo Architecture" in res_read.json()["content"]

            cmds = await client.get("/api/commands", params={"workspace": str(tmp_path)})
            assert any(c["name"] == "mcp__demo_api__security_audit" for c in cmds.json()["commands"])
        finally:
            await app.state.mcp_manager.close_all()


async def test_hardened_grader_accepts_unresolved_workspace_path(tmp_path: Path) -> None:
    """Regression: grade_submission should resolve workspace internally rather than rejecting relative/unnormalized Paths."""
    (task,) = get_tasks(["bug-01-calculator"])
    ws = tmp_path / "sub" / ".." / "work"
    ws.mkdir(parents=True, exist_ok=True)
    (patch,) = task.reference_edits
    (ws / "calculator.py").write_text(
        task.files["calculator.py"].replace(patch["old_text"], patch["new_text"]),
        encoding="utf-8",
    )
    grade = await grade_submission(task, ws, "local", "unused")
    assert grade.exit_code == 0, grade.stdout + grade.stderr
