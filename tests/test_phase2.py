"""Comprehensive tests for Phase 2: Progressive Skills, MCP (Stdio + Streamable HTTP), and Explorer Subagent."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import MockLLMClient
from forge_agent.core.subagent import ExplorerSubagent, build_readonly_explorer_registry
from forge_agent.mcp.client import MCPServerConfig, StreamableHttpMCPClient
from forge_agent.mcp.manager import MCPManager
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.skills.loader import SkillRegistry, build_load_skill_tool, default_skill_dirs
from forge_agent.tools.registry import ToolContext, ToolRegistry

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_WORKSPACE = REPO_ROOT / "examples" / "buggy_calculator"
MCP_DEMO_SERVER = REPO_ROOT / "examples" / "mcp_demo_server.py"


@pytest.mark.asyncio
async def test_skill_discovery_catalog_and_on_demand_load(tmp_path: Path) -> None:
    # Create a workspace-local skill that overrides a built-in name AND includes a reference resource
    ws_skill_dir = tmp_path / ".forge" / "skills" / "custom-ops"
    (ws_skill_dir / "references").mkdir(parents=True)
    (ws_skill_dir / "references" / "playbook.md").write_text("# Playbook", encoding="utf-8")
    (ws_skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: custom-ops\n"
        "description: Workspace-local incident triage SOP.\n"
        "tags: [ops, triage]\n"
        "---\n\n"
        "# Detailed Incident SOP\n"
        "UNIQUE_BODY_MARKER_ONLY_LOADED_ON_DEMAND\n",
        encoding="utf-8",
    )

    registry = SkillRegistry(default_skill_dirs(workspace_root=tmp_path))
    names = [s.name for s in registry.list_skills()]
    assert "python-debugging" in names
    assert "code-review" in names
    assert "custom-ops" in names

    # L1 catalog stays tiny and must NOT inline full SKILL.md bodies
    catalog = registry.format_catalog()
    assert "custom-ops" in catalog
    assert "UNIQUE_BODY_MARKER_ONLY_LOADED_ON_DEMAND" not in catalog

    # L2 on-demand activation via `load_skill` tool loads full body and sibling resources
    tool = build_load_skill_tool(registry)
    ctx = ToolContext(
        workspace_root=tmp_path,
        sandbox=LocalSandbox(tmp_path),
        session_id="s1",
        run_id="r1",
    )
    res = await tool.handler({"name": "custom-ops"}, ctx)
    assert not res.is_error
    assert "UNIQUE_BODY_MARKER_ONLY_LOADED_ON_DEMAND" in res.output
    assert "references/playbook.md" in res.output
    assert res.metadata["skill_name"] == "custom-ops"


@pytest.mark.asyncio
async def test_mcp_stdio_client_and_registry_mount(tmp_path: Path) -> None:
    manager = MCPManager()
    try:
        cfg = MCPServerConfig(
            name="demo-inspector",
            transport="stdio",
            command=sys.executable,
            args=[str(MCP_DEMO_SERVER)],
            cwd=str(REPO_ROOT),
            env={"PYTHONIOENCODING": "cp1252"},  # MCP wire encoding is UTF-8 regardless of locale
        )
        discovered = await manager.connect_server(cfg)
        tool_names = [t.name for t in discovered]
        assert "repo_metrics" in tool_names
        assert "dependency_audit" in tool_names
        assert all(t.read_only for t in discovered)

        registry = ToolRegistry()
        mounted = manager.mount_into_registry(registry)
        assert "mcp__demo_inspector__repo_metrics" in mounted

        # Execute mounted MCP tool seamlessly via ToolRegistry
        workspace = tmp_path / "示例项目"
        workspace.mkdir()
        (workspace / "main.py").write_text("x = 1\n", encoding="utf-8")
        ctx = ToolContext(
            workspace_root=workspace,
            sandbox=LocalSandbox(workspace),
            session_id="s1",
            run_id="r1",
        )
        res = await registry.execute(
            "mcp__demo_inspector__repo_metrics",
            {"workspace": str(workspace)},
            ctx,
        )
        assert not res.is_error
        payload = json.loads(res.output)
        assert payload["workspace"] == str(workspace.resolve())
        assert payload["files"] == 1
        assert ".py" in payload["by_extension"]

        # SecurityPolicyHook auto-allows readOnlyHint MCP tools, requires approval for non-read-only MCP tools
        hooks = HookEngine(
            [SecurityPolicyHook(require_approval_for_edits=True, read_only_tools=registry.read_only_names())]
        )
        assert (
            hooks.evaluate_pre_tool("mcp__demo_inspector__repo_metrics", {}).action
            == HookAction.ALLOW
        )
        assert (
            hooks.evaluate_pre_tool("mcp__github__create_issue", {"title": "x"}).action
            == HookAction.REQUIRE_APPROVAL
        )
    finally:
        await manager.close_all()


@pytest.mark.asyncio
async def test_mcp_streamable_http_client_json_and_sse() -> None:
    seen_session_headers: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_session_headers.append(request.headers.get("mcp-session-id"))
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        req_id = body.get("id")

        if method == "initialize":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json", "Mcp-Session-Id": "sess-http-42"},
                json={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-http-mcp", "version": "1.0"},
                    },
                },
            )
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "tools/list":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {
                                "name": "ping_service",
                                "description": "Check service health",
                                "inputSchema": {"type": "object", "properties": {}},
                                "annotations": {"readOnlyHint": True},
                            }
                        ]
                    },
                },
            )
        if method == "tools/call":
            sse_payload = (
                "event: message\n"
                f"data: {json.dumps({'jsonrpc': '2.0', 'id': req_id, 'result': {'content': [{'type': 'text', 'text': 'pong-via-sse'}], 'isError': False}})}\n\n"
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                text=sse_payload,
            )
        return httpx.Response(404)

    cfg = MCPServerConfig(name="remote-http", transport="http", url="http://mcp.local/rpc")
    client = StreamableHttpMCPClient(cfg, transport=httpx.MockTransport(handler))
    try:
        await client.connect()
        assert client.server_info["name"] == "mock-http-mcp"
        tools = await client.list_tools()
        assert len(tools) == 1
        assert tools[0].qualified_name == "mcp__remote_http__ping_service"
        assert tools[0].read_only is True

        text, is_err = await client.call_tool("ping_service", {})
        assert text == "pong-via-sse"
        assert is_err is False
        # Session ID captured on initialize and forwarded on subsequent requests
        assert "sess-http-42" in seen_session_headers[1:]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_explorer_subagent_context_isolation_and_readonly(tmp_path: Path) -> None:
    # Verify physical read-only tool restriction (zero mutating/shell/network tools)
    ro_registry = build_readonly_explorer_registry()
    assert set(ro_registry.list_names()) == {"read_file", "grep_search", "glob_files", "repo_map", "code_symbols"}
    assert not (set(ro_registry.list_names()) & {"write_file", "edit_file", "multi_edit", "run_bash", "web_fetch"})

    ws = tmp_path / "calc_explore"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)

    parent_events: list[AgentEvent] = []

    async def capture(ev: AgentEvent) -> None:
        parent_events.append(ev)

    sandbox = LocalSandbox(ws)
    explorer = ExplorerSubagent(llm=MockLLMClient(), sandbox=sandbox, max_steps=5)
    parent_ctx = ToolContext(
        workspace_root=ws,
        sandbox=sandbox,
        session_id="sess_parent",
        run_id="run_parent",
        step=1,
        emit_event=capture,
    )

    res = await explorer.explore(task="定位 calculator.py 的缺陷", parent_ctx=parent_ctx)
    assert res.steps >= 2
    assert res.isolated_messages >= 5
    assert "calculator.py" in res.files_inspected
    assert "safe_divide" in res.report

    ev_types = [e.type for e in parent_events]
    assert EventType.SUBAGENT_STARTED in ev_types
    assert EventType.SUBAGENT_COMPLETED in ev_types


@pytest.mark.asyncio
async def test_api_phase2_skills_mcp_and_subagent_e2e(tmp_path: Path) -> None:
    ws = tmp_path / "calc_p2"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)

    cfg = Settings(
        forge_provider="mock",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "p2.db"),
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        try:
            # 1. Inspect skills & capabilities
            r_skills = await client.get("/api/skills")
            assert r_skills.status_code == 200
            skill_names = [s["name"] for s in r_skills.json()["skills"]]
            assert "python-debugging" in skill_names

            # 2. One-click attach bundled stdio MCP server
            r_mcp = await client.post("/api/mcp/connect-demo")
            assert r_mcp.status_code == 200
            assert r_mcp.json()["server"] == "demo-inspector"
            assert any(t["name"] == "repo_metrics" for t in r_mcp.json()["tools"])

            # 3. Create session & run Phase 2 prompt (activates skill + explorer subagent + MCP tool)
            r_sess = await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "provider": "mock", "sandbox_mode": "local"},
            )
            session_id = r_sess.json()["session"]["id"]

            r_run = await client.post(
                f"/api/sessions/{session_id}/runs",
                json={
                    "prompt": "请加载 skill 并派发 explore 子代理结合 mcp 分析工作区",
                    "require_approval_for_edits": True,
                    "enable_explorer": True,
                },
            )
            assert r_run.status_code == 200
            run_id = r_run.json()["run_id"]

            seen_events: list[str] = []
            async with client.stream("GET", f"/api/runs/{run_id}/events") as resp:
                assert resp.status_code == 200
                async for line in resp.aiter_lines():
                    if line.startswith("event: "):
                        seen_events.append(line.removeprefix("event: ").strip())

            assert "skill_loaded" in seen_events
            assert "subagent_started" in seen_events
            assert "subagent_completed" in seen_events
            assert "run_completed" in seen_events

            # 4. Verify persisted Observability traces include skill, subagent, and mcp spans
            r_detail = await client.get(f"/api/sessions/{session_id}")
            trace_kinds = {t["kind"] for t in r_detail.json()["traces"]}
            assert "skill" in trace_kinds
            assert "subagent" in trace_kinds
            assert "mcp" in trace_kinds
        finally:
            await client.delete("/api/mcp/servers/demo-inspector")


@pytest.mark.asyncio
async def test_api_custom_skill_crud_and_mcp_json_import(tmp_path: Path) -> None:
    cfg = Settings(
        forge_provider="mock",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "ext.db"),
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Create custom SKILL.md via REST API
        r_save = await client.post(
            "/api/skills",
            json={
                "name": "sql-tuning",
                "description": "Diagnose slow PostgreSQL queries and recommend indexes.",
                "tags": ["sql", "postgres"],
                "body": "# SQL Tuning SOP\n1. Run EXPLAIN ANALYZE.\n2. Check sequential scans.",
            },
        )
        assert r_save.status_code == 200
        assert r_save.json()["skill"]["editable"] is True

        # 2. Read skill detail
        r_get = await client.get("/api/skills/sql-tuning")
        assert r_get.status_code == 200
        assert "EXPLAIN ANALYZE" in r_get.json()["skill"]["body"]

        # 3. Delete custom skill
        r_del = await client.delete("/api/skills/sql-tuning")
        assert r_del.status_code == 200
        assert (await client.get("/api/skills/sql-tuning")).status_code == 404

        # 4. Import standard Claude/Cursor mcpServers JSON & verify persistence file written
        mcp_json = json.dumps(
            {
                "mcpServers": {
                    "imported-demo": {
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": [str(MCP_DEMO_SERVER)],
                        "cwd": str(REPO_ROOT),
                    }
                }
            }
        )
        try:
            r_imp = await client.post("/api/mcp/import-json", json={"config_json": mcp_json})
            assert r_imp.status_code == 200
            assert "imported-demo" in r_imp.json()["connected"]
            assert (tmp_path / "mcp_servers.json").exists()
        finally:
            await client.delete("/api/mcp/servers/imported-demo")
