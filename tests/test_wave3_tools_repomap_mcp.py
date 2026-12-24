"""Wave 3 regression suite covering Tools, ProcessManager, Sandbox, RepoMap, Memory, Mentions, Hooks, Recipes, Skills & MCP (T1-T6, K9)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from forge_agent.core.context import _collect_workspace_file_preview
from forge_agent.core.diagnostics import DiagnosticReport, run_diagnostics
from forge_agent.core.memory import append_memory_entry, load_layered_memory
from forge_agent.core.mentions import resolve_at_mentions
from forge_agent.core.post_hooks import _clip_hook_output
from forge_agent.core.recipes import parse_recipe_yaml
from forge_agent.core.repomap import build_repo_map
from forge_agent.mcp.client import MCPResourceDef, MCPServerConfig, MCPToolDef
from forge_agent.mcp.manager import ConnectedMCPServer, MCPManager
from forge_agent.sandbox.docker_sandbox import DockerSandbox
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.skills.loader import SkillRegistry
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.process_manager import BackgroundProcessManager, ManagedProcess
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry


@pytest.mark.asyncio
async def test_t1_t4_grep_truncation_context_quota_and_diagnostics_timeout(tmp_path: Path):
    # T1: grep_search counts MATCHED lines (not context lines) and emits explicit truncation footer
    f = tmp_path / "foo-123-bar.py"
    lines = []
    for i in range(1, 25):
        lines.append(f"# header {i}")
        lines.append(f"TARGET_HIT_{i} = {i}")
        lines.append(f"# footer {i}")
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")
    res = await reg.execute("grep_search", {"pattern": "TARGET_HIT_", "context_lines": 2, "max_results": 5}, ctx)
    assert not res.is_error
    assert res.metadata["truncated"] is True
    assert "truncated at 5 matches" in res.output
    # All 5 matched hits present despite 2 context lines each (previously context lines ate the quota!)
    for i in range(1, 6):
        assert f"TARGET_HIT_{i}" in res.output
    # Filename with `-123-` parsed intact!
    assert "foo-123-bar.py:" in res.output

    # T4: code_symbols emits truncation footer when hits > max_results
    sym_file = tmp_path / "syms.py"
    sym_file.write_text("\n".join(f"x_{i} = my_func({i})" for i in range(15)) + "\n", encoding="utf-8")
    sres = await reg.execute("code_symbols", {"symbol": "my_func", "action": "references", "max_results": 5}, ctx)
    assert not sres.is_error
    assert sres.metadata["truncated"] is True
    assert "truncated at 5 hits" in sres.output

    # T4: lsp_diagnostics NEVER falsely claims "Diagnostics clean" when an external provider times out!
    (tmp_path / "ok.py").write_text("X = 1\n", encoding="utf-8")
    with (
        patch("forge_agent.core.diagnostics.detect_available_providers", return_value={"pyright": "pyright"}),
        patch("forge_agent.core.diagnostics._run_pyright", new=AsyncMock(return_value=([], True))),
    ):
        report = await run_diagnostics(tmp_path, "ok.py", timeout=5.0, use_external=True)
    assert report.providers_timed_out == ["pyright"]
    txt = report.format_text()
    assert "Diagnostics incomplete" in txt
    assert "TIMED OUT: pyright" in txt
    assert "Diagnostics clean" not in txt


def test_t2_process_manager_next_line_cursor_never_skips_unread_lines(tmp_path: Path):
    pm = BackgroundProcessManager()
    dummy_proc = type("DummyProc", (), {"returncode": 0, "pid": 1234})()
    mp = ManagedProcess(id="bg_test", run_id="r1", command="echo", cwd=tmp_path, proc=dummy_proc)
    assert mp.lines.maxlen == 4000
    for i in range(350):
        mp.append_line(f"line-{i}")
    pm._procs[mp.id] = mp

    # Reading 100 lines starting at 0 MUST return actual_next_line=100 (NOT 350!)
    _, chunk1, next1, dropped1 = pm.read_output_window("bg_test", tail_lines=100, since_line=0)
    assert next1 == 100 and dropped1 == 0
    assert "line-0" in chunk1 and "line-99" in chunk1 and "line-100" not in chunk1

    # Next poll picks up cleanly at line 100 with zero skipped lines!
    _, chunk2, next2, dropped2 = pm.read_output_window("bg_test", tail_lines=100, since_line=next1)
    assert next2 == 200 and dropped2 == 0
    assert "line-100" in chunk2 and "line-199" in chunk2


@pytest.mark.asyncio
async def test_t3_sandbox_partial_output_on_timeout_and_docker_persistent_timeout_wrapper(tmp_path: Path):
    sb = LocalSandbox(tmp_path)
    # on_output=None timeout MUST preserve pre-timeout stdout
    cmd = f'"{sys.executable}" -u -c "import time; print(\'BEFORE_TIMEOUT_MARKER\', flush=True); time.sleep(5)"'
    res = await sb.run_command(cmd, timeout=1)
    assert res.timed_out is True
    assert "BEFORE_TIMEOUT_MARKER" in res.stdout

    # Persistent DockerSandbox wraps command with in-container `timeout -k 5` passing command safely as $1
    dsb = DockerSandbox(tmp_path, persistent=True)
    exec_args = dsb.build_exec_args("echo 'hi \"world\"'", timeout=42)
    joined = " ".join(exec_args)
    assert "timeout -k 5 42" in joined
    assert exec_args[-1] == "echo 'hi \"world\"'"


def test_t5_t6_repomap_breadth_preview_memory_head_tail_mentions_hooks_and_recipes(tmp_path: Path):
    # T5: Breadth-balanced preview represents multiple top-level folders even when `assets/` has 60 files
    assets = tmp_path / "assets"
    assets.mkdir()
    for i in range(60):
        (assets / f"icon_{i:02d}.png").write_bytes(b"x")
    src = tmp_path / "src"
    src.mkdir()
    for i in range(12):
        (src / f"mod_{i:02d}.py").write_text(
            "\n".join(f"def fn_{i}_{j}(a, b):\n    return a + b\n" for j in range(15)),
            encoding="utf-8",
        )
    preview, _ = _collect_workspace_file_preview(tmp_path, max_files=40)
    assert any(p.startswith("src/") for p in preview)

    # T5: RepoMap dynamic symbol budgeting renders many files (never breaking after 1 file!)
    rm = build_repo_map(tmp_path, max_files=12, max_chars=2400)
    assert rm.files_shown >= 6

    # T6: memory.py head+tail truncation keeps newly appended tail notes visible!
    mem_file = tmp_path / "FORGE.md"
    mem_file.write_text("HEADER_START\n" + ("middle filler line\n" * 800), encoding="utf-8")
    ok, _ = append_memory_entry(mem_file, content="CRITICAL_RECENT_TAIL_NOTE_XYZ")
    assert ok
    loaded = load_layered_memory(tmp_path, max_project_chars=2000)
    assert "HEADER_START" in loaded
    assert "CRITICAL_RECENT_TAIL_NOTE_XYZ" in loaded

    # T6: mentions.py supports line ranges on >256KB files, @problems filters .py before capping, and shows skipped
    big = tmp_path / "big.log"
    big.write_text("\n".join(f"log line {i} " + ("x" * 100) for i in range(1, 3200)) + "\n", encoding="utf-8")
    assert big.stat().st_size > 256_000
    mres = resolve_at_mentions("Check @big.log:2500-2505 and @big.log", tmp_path)
    assert any(m.rel_path == "big.log" and "log line 2500" in m.content for m in mres.mentions)
    blk = mres.format_context_block()
    assert "[Skipped @mentions:" in blk and "big.log (file too large" in blk

    # T6: PostToolUse / Stop clip preserves tail assertion tracebacks
    pytest_out = ("collecting ... " + ("." * 1500) + "\n") + ("x" * 5000) + "\nFAILED tests/test_a.py::test_x - AssertionError: 1 != 2"
    clipped = _clip_hook_output(pytest_out, max_chars=4000)
    assert "AssertionError: 1 != 2" in clipped

    # T6: RecipeStep supports verify_timeout clamped 5..600 (default 90)
    spec = parse_recipe_yaml("name: t\nsteps:\n  - id: s1\n    prompt: hi\n    verify_cmd: pytest\n    verify_timeout: 180\n")
    assert spec.steps[0].verify_timeout == 180
    spec_def = parse_recipe_yaml("name: t2\nsteps:\n  - id: s1\n    prompt: hi\n")
    assert spec_def.steps[0].verify_timeout == 90


def test_k9_t5_mcp_deterministic_order_static_read_resource_canonical_schema_and_skills(tmp_path: Path):
    # K9: Canonical nested dict key sorting in Tool.to_openai_schema()
    async def _noop(args, ctx):
        return ToolExecutionResult(output="ok")

    t1 = Tool("m", "d", {"type": "object", "properties": {"z": {"type": "string"}, "a": {"type": "integer"}}}, _noop)
    t2 = Tool("m", "d", {"properties": {"a": {"type": "integer"}, "z": {"type": "string"}}, "type": "object"}, _noop)
    assert json.dumps(t1.to_openai_schema()) == json.dumps(t2.to_openai_schema())

    # K9: MCP manager produces identical tool schemas regardless of server connection order,
    # and mcp_read_resource description is static (with separate mcp_list_resources tool)
    def _make_mgr(order: list[str]) -> list[dict[str, Any]]:
        mgr = MCPManager()
        for sname in order:
            dummy_client = type("C", (), {"call_tool": AsyncMock(), "read_resource": AsyncMock()})()
            spec = MCPToolDef(
                server_name=sname,
                name="ping",
                description="Ping " * 300,  # verify description cap <= 800
                input_schema={"type": "object", "properties": {"b": {"type": "string"}, "a": {"type": "string"}}},
            )
            res_obj = MCPResourceDef(server_name=sname, uri=f"mem://{sname}/doc", name=f"{sname}_doc")

            mgr._servers[sname] = ConnectedMCPServer(
                config=MCPServerConfig(name=sname, transport="stdio", command="echo"),
                client=dummy_client,
                tools=[spec],
                resources=[res_obj],
            )
        reg = ToolRegistry()
        mgr.mount_into_registry(reg)
        assert reg.get("mcp_list_resources") is not None
        rr = reg.get("mcp_read_resource")
        assert rr is not None and "mem://" not in rr.description
        return reg.to_openai_schemas()

    s_ab = _make_mgr(["alpha", "beta"])
    s_ba = _make_mgr(["beta", "alpha"])
    assert json.dumps(s_ab) == json.dumps(s_ba)
    ping_schema = next(s for s in s_ab if s["function"]["name"] == "mcp__alpha__ping")
    assert len(ping_schema["function"]["description"]) <= 803

    # T5-Skills: Case-insensitive override + L3 start_line/end_line slicing + >12k default ceiling
    d1 = tmp_path / "s_base"
    d2 = tmp_path / "s_override"
    (d1 / "DemoSkill").mkdir(parents=True)
    (d1 / "DemoSkill" / "SKILL.md").write_text("---\nname: DemoSkill\ndescription: base\n---\nbase body", encoding="utf-8")
    (d2 / "demoskill").mkdir(parents=True)
    (d2 / "demoskill" / "SKILL.md").write_text("---\nname: demoskill\ndescription: override\n---\noverride body", encoding="utf-8")
    (d2 / "demoskill" / "references").mkdir(parents=True)
    (d2 / "demoskill" / "references" / "ref.txt").write_text("\n".join(f"L{i}: " + ("z" * 40) for i in range(1, 500)), encoding="utf-8")

    sreg = SkillRegistry([d1, d2])
    assert len(sreg.list_skills()) == 1
    assert sreg.get("DemoSkill").description == "override"
    _, body, _ = sreg.load_skill_body("DemoSkill")
    assert "override body" in body
    full_ref = sreg.read_skill_resource("demoskill", "references/ref.txt")
    assert len(full_ref) > 15_000  # no longer hard-chopped at 12,000!
    sliced_ref = sreg.read_skill_resource("demoskill", "references/ref.txt", start_line=450, end_line=455)
    assert "L450:" in sliced_ref and "L455:" in sliced_ref and "L1:" not in sliced_ref
