"""ForgeAgent v0.36.0 regression & feature tests:
- Agentic tool ergonomics (edit_file replace_all / line hints / difflib suggestion,
  grep_search glob/flags/context/files_only, read_file long-line & EOF bounds,
  git_inspect blame & show patch, process_list & incremental process_output since_line)
- MCP 64-char tool-name cap, image block summary, SSE multi-line parsing, config retention
- Docker ephemeral container naming & pool replacement hygiene
- RepoMap query-prioritized ranking & Java/Rust symbol extraction
- FastAPI Host DNS-rebinding / Cross-Origin CSRF / FORGE_API_TOKEN middleware & POST /api/recipes/run
- Web & Eval Studio Dark Mode + dynamic /api/modes UI + packaging checks
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMClient, LLMResponse
from forge_agent.core.repomap import build_repo_map
from forge_agent.mcp.client import (
    MCPToolDef,
    StreamableHttpMCPClient,
    _format_mcp_call_result,
)
from forge_agent.mcp.manager import ConnectedMCPServer, MCPManager, MCPServerConfig
from forge_agent.sandbox.docker_sandbox import DockerSandbox, DockerSandboxPool
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.tools import builtin as builtin_mod
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.registry import ToolContext


def _ctx(ws: Path) -> ToolContext:
    return ToolContext(
        workspace_root=ws,
        sandbox=LocalSandbox(ws),
        session_id="s-v36",
        run_id="r-v36",
    )


# ---------------------------------------------------------------------------
# 1. Agentic Tool Ergonomics
# ---------------------------------------------------------------------------


async def test_edit_file_replace_all_and_error_hints(tmp_path: Path) -> None:
    reg = build_default_registry()
    edit_tool = reg.get("edit_file")
    assert edit_tool is not None
    ctx = _ctx(tmp_path)

    target = tmp_path / "sample.py"
    target.write_text(
        "def compute(val):\n"
        "    old_name = val + 1\n"
        "    return old_name * 2\n",
        encoding="utf-8",
    )

    # Multi-match without replace_all reports exact line numbers
    res_dup = await edit_tool.handler(
        {"path": "sample.py", "old_text": "old_name", "new_text": "new_name"},
        ctx,
    )
    assert res_dup.is_error is True
    assert "2" in res_dup.output and "3" in res_dup.output
    assert "replace_all" in res_dup.output

    # replace_all=True replaces every match cleanly
    res_all = await edit_tool.handler(
        {"path": "sample.py", "old_text": "old_name", "new_text": "new_name", "replace_all": True},
        ctx,
    )
    assert res_all.is_error is False
    assert res_all.metadata["replacements"] == 2
    assert target.read_text(encoding="utf-8").count("new_name") == 2

    # 0-match produces difflib closest-line suggestion
    res_miss = await edit_tool.handler(
        {"path": "sample.py", "old_text": "    return new_name * 3", "new_text": "    return new_name * 4"},
        ctx,
    )
    assert res_miss.is_error is True
    assert "Closest line" in res_miss.output
    assert "3:" in res_miss.output


@pytest.mark.parametrize("force_python_fallback", [False, True])
async def test_grep_search_filters_context_and_files_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, force_python_fallback: bool
) -> None:
    if force_python_fallback:
        monkeypatch.setattr(builtin_mod.shutil, "which", lambda *_args, **_kw: None)

    (tmp_path / "a.py").write_text(
        "line_before = 1\n"
        "result = foo(bar[0])\n"
        "line_after = 2\n",
        encoding="utf-8",
    )
    (tmp_path / "b.txt").write_text("FOO(bar[0]) in txt\n", encoding="utf-8")
    (tmp_path / "long.py").write_text("needle " + ("x" * 700) + "\n", encoding="utf-8")

    reg = build_default_registry()
    grep = reg.get("grep_search")
    assert grep is not None
    ctx = _ctx(tmp_path)

    # fixed_strings + glob + context_lines
    r1 = await grep.handler(
        {
            "pattern": "foo(bar[0])",
            "glob": "*.py",
            "fixed_strings": True,
            "context_lines": 1,
        },
        ctx,
    )
    assert r1.is_error is False
    assert "a.py:2:" in r1.output
    assert "line_before = 1" in r1.output
    assert "line_after = 2" in r1.output
    assert "b.txt" not in r1.output

    # case_insensitive + fixed_strings + files_only across both files
    r2 = await grep.handler(
        {
            "pattern": "foo(bar[0])",
            "fixed_strings": True,
            "case_insensitive": True,
            "files_only": True,
        },
        ctx,
    )
    assert r2.is_error is False
    lines = [ln.strip() for ln in r2.output.splitlines() if ln.strip() and not ln.startswith("...")]
    assert "a.py" in lines and "b.txt" in lines

    # Long line truncation (500-char cap)
    r3 = await grep.handler({"pattern": "needle", "glob": "long.py"}, ctx)
    assert r3.is_error is False
    assert "needle" in r3.output
    assert r3.output.endswith("...")
    assert len(r3.output) < 560


async def test_read_file_long_line_eof_and_empty(tmp_path: Path) -> None:
    reg = build_default_registry()
    read_tool = reg.get("read_file")
    assert read_tool is not None
    ctx = _ctx(tmp_path)

    (tmp_path / "empty.txt").write_text("", encoding="utf-8")
    r_empty = await read_tool.handler({"path": "empty.txt"}, ctx)
    assert r_empty.is_error is False
    assert "empty" in r_empty.output.lower()

    (tmp_path / "short.txt").write_text("a\nb\n", encoding="utf-8")
    r_eof = await read_tool.handler({"path": "short.txt", "start_line": 50, "end_line": 60}, ctx)
    assert r_eof.is_error is False
    assert "2 lines" in r_eof.output

    (tmp_path / "min.js").write_text("var x='" + ("a" * 5000) + "';\n", encoding="utf-8")
    r_min = await read_tool.handler({"path": "min.js"}, ctx)
    assert r_min.is_error is False
    assert "truncated" in r_min.output
    assert len(r_min.output) < 4500


async def test_git_inspect_blame_and_show_patch(tmp_path: Path) -> None:
    def _git(*args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=str(tmp_path),
            check=True,
            capture_output=True,
            text=True,
        )

    _git("init")
    _git("config", "user.email", "dev@example.com")
    _git("config", "user.name", "Forge Dev")
    (tmp_path / "hello.py").write_text("x = 1\ny = 2\nz = 3\n", encoding="utf-8")
    _git("add", "hello.py")
    _git("commit", "-m", "initial commit")

    reg = build_default_registry()
    git_tool = reg.get("git_inspect")
    assert git_tool is not None
    ctx = _ctx(tmp_path)

    r_stat = await git_tool.handler({"action": "show", "ref": "HEAD", "patch": False}, ctx)
    assert r_stat.is_error is False
    assert "initial commit" in r_stat.output
    assert "+x = 1" not in r_stat.output

    r_patch = await git_tool.handler({"action": "show", "ref": "HEAD", "patch": True}, ctx)
    assert r_patch.is_error is False
    assert "+x = 1" in r_patch.output

    r_blame = await git_tool.handler(
        {"action": "blame", "path": "hello.py", "start_line": 2, "end_line": 3},
        ctx,
    )
    assert r_blame.is_error is False
    assert "Forge Dev" in r_blame.output
    assert "y = 2" in r_blame.output
    assert "x = 1" not in r_blame.output


async def test_process_list_and_incremental_since_line(tmp_path: Path) -> None:
    pm = get_process_manager()
    reg = build_default_registry()
    ctx = _ctx(tmp_path)

    # SecurityPolicyHook treats process_list as read-only ALLOW
    hook = SecurityPolicyHook()
    verdict = hook.evaluate("process_list", {})
    assert verdict.action == HookAction.ALLOW

    run_bash = reg.get("run_bash")
    proc_list = reg.get("process_list")
    proc_out = reg.get("process_output")
    assert run_bash and proc_list and proc_out

    try:
        cmd = f'"{sys.executable}" -c "print(\'L1\'); print(\'L2\'); print(\'L3\')"'
        start_res = await run_bash.handler({"command": cmd, "background": True}, ctx)
        assert start_res.is_error is False
        pid = start_res.metadata["process_id"]

        # Wait briefly for short command to flush
        import asyncio
        for _ in range(40):
            rec = pm.get(pid)
            if rec and rec.proc.returncode is not None:
                break
            await asyncio.sleep(0.05)

        listed = await proc_list.handler({}, ctx)
        assert listed.is_error is False
        assert pid in listed.output

        first = await proc_out.handler({"process_id": pid, "since_line": 0}, ctx)
        assert first.is_error is False
        assert "L1" in first.output and "L3" in first.output
        next_line = first.metadata["next_line"]
        assert next_line >= 3

        second = await proc_out.handler({"process_id": pid, "since_line": next_line}, ctx)
        assert second.is_error is False
        assert "(no new output" in second.output
    finally:
        await pm.cleanup_run("r-v36")


# ---------------------------------------------------------------------------
# 2. MCP, Docker, and RepoMap Hardening
# ---------------------------------------------------------------------------


def test_mcp_tool_name_cap_image_summary_and_sse_parsing(tmp_path: Path) -> None:
    short = MCPToolDef(server_name="remote_http", name="ping_service", description="ok", input_schema={})
    assert short.qualified_name == "mcp__remote_http__ping_service"

    long_def = MCPToolDef(
        server_name="enterprise_observability_cluster_server",
        name="query_distributed_trace_span_metrics_by_service_and_region",
        description="long",
        input_schema={},
    )
    assert len(long_def.qualified_name) <= 64
    assert long_def.qualified_name.startswith("mcp__")
    # Deterministic hash suffix
    long_def2 = MCPToolDef(
        server_name="enterprise_observability_cluster_server",
        name="query_distributed_trace_span_metrics_by_service_and_region",
        description="long",
        input_schema={},
    )
    assert long_def.qualified_name == long_def2.qualified_name

    # Image block summarized rather than dumping base64
    b64_payload = "A" * 10_000
    formatted, is_err = _format_mcp_call_result(
        {
            "content": [
                {"type": "text", "text": "Screenshot captured"},
                {"type": "image", "mimeType": "image/png", "data": b64_payload},
            ]
        }
    )
    assert is_err is False
    assert "Screenshot captured" in formatted
    assert "image/png" in formatted
    assert b64_payload[:100] not in formatted

    # StreamableHttpMCPClient headers & multi-line SSE data parsing
    client = StreamableHttpMCPClient(
        MCPServerConfig(name="demo", transport="http", url="http://127.0.0.1:9999/mcp")
    )
    headers = client._build_headers()
    assert headers.get("MCP-Protocol-Version")

    sse_lines = [
        "event: message",
        'data: {"jsonrpc": "2.0",',
        'data:  "id": 7, "result": {"ok": true}}',
        "",
    ]
    parsed = StreamableHttpMCPClient._parse_sse_events(sse_lines, expected_id=7)
    assert parsed is not None
    assert parsed["id"] == 7
    assert parsed["result"]["ok"] is True

    # MCPManager.save_configs_to_file preserves disconnected/failed server entries
    cfg_file = tmp_path / "mcp_servers.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "offline_srv": {
                        "transport": "http",
                        "url": "http://127.0.0.1:9998/mcp",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    mgr = MCPManager()
    mgr._failed["offline_srv"] = "Connection refused"
    live_cfg = MCPServerConfig(name="live_srv", transport="stdio", command="python", args=["-V"])
    mgr._servers["live_srv"] = ConnectedMCPServer(config=live_cfg, client=client, tools=[])
    mgr.save_configs_to_file(cfg_file)
    saved = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "offline_srv" in saved["mcpServers"]
    assert "live_srv" in saved["mcpServers"]


def test_docker_ephemeral_naming_and_pool_replacement(tmp_path: Path) -> None:
    sb = DockerSandbox(workspace_root=tmp_path)
    args = sb.build_docker_args("echo hi", container_name="forge-ephem-123")
    assert "--name" in args
    assert args[args.index("--name") + 1] == "forge-ephem-123"

    ws1 = tmp_path / "ws1"
    ws2 = tmp_path / "ws2"
    ws1.mkdir()
    ws2.mkdir()
    pool = DockerSandboxPool()
    first = pool.get_or_create("sess-1", ws1)
    second = pool.get_or_create("sess-1", ws2)
    assert first is not second
    assert first.container_name != second.container_name


def test_repomap_query_priority_and_java_rust_symbols(tmp_path: Path) -> None:
    # Create 360 filler files starting with "aaa_" so alphabetical cap would drop "zzz_"
    filler_dir = tmp_path / "aaa_filler"
    filler_dir.mkdir()
    for i in range(360):
        (filler_dir / f"mod_{i:03d}.py").write_text(f"def helper_{i}():\n    return {i}\n", encoding="utf-8")

    # Target files well past alphabetical index 350
    (tmp_path / "zzz_billing_service.java").write_text(
        "public class BillingService {\n"
        "    public Invoice chargeInvoice(long invoiceId) {\n"
        "        return null;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "zzz_ledger.rs").write_text(
        "pub struct LedgerEngine;\n"
        "pub(crate) fn reconcile_entries<T>(items: &[T]) -> usize { items.len() }\n",
        encoding="utf-8",
    )

    rm = build_repo_map(tmp_path, query="billing invoice ledger reconcile", max_files=10)
    assert "zzz_billing_service.java" in rm.text
    assert "chargeInvoice" in rm.text
    assert "zzz_ledger.rs" in rm.text
    assert "reconcile_entries" in rm.text


# ---------------------------------------------------------------------------
# 3. Backend Security Middleware & POST /api/recipes/run
# ---------------------------------------------------------------------------


async def test_security_guard_host_csrf_and_api_token(tmp_path: Path) -> None:
    cfg = Settings(
        forge_provider="openai",
        forge_db_path=str(tmp_path / "sec.db"),
        forge_api_token="super-secret-token-v36",
    )
    app = create_app(cfg)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
        # Health endpoint is token-exempt and includes security headers
        r_health = await client.get("/api/health")
        assert r_health.status_code == 200
        assert r_health.headers.get("x-content-type-options") == "nosniff"
        assert r_health.headers.get("referrer-policy") == "same-origin"

        # DNS-rebinding Host rejected
        r_host = await client.get("/api/health", headers={"Host": "evil.attacker.com"})
        assert r_host.status_code == 403

        # Missing token -> 401
        r_no_tok = await client.get("/api/sessions")
        assert r_no_tok.status_code == 401

        # Bearer token -> 200
        r_bearer = await client.get("/api/sessions", headers={"Authorization": "Bearer super-secret-token-v36"})
        assert r_bearer.status_code == 200

        # X-Forge-Token -> 200
        r_hdr = await client.get("/api/sessions", headers={"X-Forge-Token": "super-secret-token-v36"})
        assert r_hdr.status_code == 200

        # Query param ?token= is ignored for regular /api/* (Authorization / X-Forge-Token only)
        r_qs = await client.get("/api/sessions?token=super-secret-token-v36")
        assert r_qs.status_code == 401

        # Cross-origin POST rejected (CSRF guard)
        r_csrf = await client.post(
            "/api/sessions",
            json={"workspace": str(tmp_path)},
            headers={
                "Authorization": "Bearer super-secret-token-v36",
                "Origin": "https://evil.attacker.com",
            },
        )
        assert r_csrf.status_code == 403

        # Same-origin POST allowed
        r_ok = await client.post(
            "/api/sessions",
            json={"workspace": str(tmp_path)},
            headers={
                "Authorization": "Bearer super-secret-token-v36",
                "Origin": "http://127.0.0.1:8000",
            },
        )
        assert r_ok.status_code == 200


class _StubRecipeLLM(LLMClient):
    model = "stub-model"

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: Any = None,
    ) -> LLMResponse:
        return LLMResponse(
            content="Step completed cleanly.",
            tool_calls=[],
            prompt_tokens=10,
            completion_tokens=5,
            model=self.model,
        )


async def test_api_recipes_run_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    recipes_dir = ws / ".forge" / "recipes"
    recipes_dir.mkdir(parents=True)
    (recipes_dir / "smoke.yaml").write_text(
        "name: smoke\n"
        "description: Smoke test recipe\n"
        "steps:\n"
        "  - name: check\n"
        "    prompt: Summarize {{target}}\n"
        "    mode: ask\n",
        encoding="utf-8",
    )

    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "rec.db")))
    def _fake_role_clients(**kwargs: Any) -> tuple[dict[str, Any], list[Any]]:
        stub = _StubRecipeLLM()
        return {"main": stub}, [stub]

    monkeypatch.setattr(app.state.llm_config, "build_role_clients", _fake_role_clients)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
        resp = await client.post(
            "/api/recipes/run",
            json={
                "recipe": "smoke",
                "workspace": str(ws),
                "params": {"target": "billing"},
            },
        )
        assert resp.status_code == 200
        body = resp.json()["result"]
        assert body["status"] == "completed"
        assert body["recipe_name"] == "smoke"
        assert len(body["step_outcomes"]) == 1
        assert body["step_outcomes"][0]["status"] == "completed"


# ---------------------------------------------------------------------------
# 4. Dark Mode, Dynamic Modes UI, and Packaging Integrity
# ---------------------------------------------------------------------------


async def test_web_dark_mode_dynamic_modes_and_packaging(tmp_path: Path) -> None:
    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "ui.db")))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
        idx = (await client.get("/")).text
        assert 'href="/assets/workbench.css"' in idx
        css = await client.get("/assets/workbench.css")
        assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
        assert '[data-theme="dark"]' in css.text
        assert "themeToggleBtn" in idx
        assert "forge_theme" in idx
        assert "/api/modes?workspace=" in idx
        assert "renderAgentModeSelect" in idx

        ev = (await client.get("/eval")).text
        assert '[data-theme="dark"]' in ev
        assert "themeToggleBtn" in ev
        assert "forge_theme" in ev

    repo_root = Path(__file__).resolve().parent.parent
    sidecar_py = (repo_root / "scripts" / "build_sidecar.py").read_text(encoding="utf-8")
    assert "cryptography" in sidecar_py
    assert "mcp_demo_server.py" in sidecar_py

    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    assert "USER forge" in dockerfile
    assert "git" in dockerfile and "nodejs" in dockerfile

    tauri_rs = (repo_root / "desktop" / "src-tauri" / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "kill_pid_tree" in tauri_rs
