"""Live API end-to-end tests (`pytest -m live`).

Every test in this module invokes a REAL LLM API via configured API key
(cloud OpenAI/DeepSeek/Qwen/Anthropic-compatible gateway OR local Ollama/vLLM/LM Studio).
No offline/mock LLM is used anywhere.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from forge_agent.api.server import create_app
from forge_agent.cli import app as cli_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.loop import AgentHarness
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.core.subagent import ExplorerSubagent
from forge_agent.eval.runner import EvalRunner
from forge_agent.eval.tasks import select_rotating_tasks
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from tests.conftest import LiveLLMConfig, REPO_ROOT, make_live_settings

pytestmark = pytest.mark.live

_BUGGY_CALCULATOR = '''"""Calculator module with two intentional bugs."""


def add(a: float, b: float) -> float:
    return a + b


def safe_divide(a: float, b: float) -> float:
    return a / b


def apply_discount(price: float, discount_rate: float) -> float:
    if discount_rate < 0 or discount_rate > 1:
        raise ValueError("discount_rate must be between 0 and 1")
    return round(price * discount_rate, 2)
'''

_TEST_CALCULATOR = '''import pytest
from calculator import add, apply_discount, safe_divide


def test_add() -> None:
    assert add(2, 3) == 5


def test_safe_divide_zero_raises_value_error() -> None:
    with pytest.raises(ValueError, match="Cannot divide by zero"):
        safe_divide(10, 0)
    assert safe_divide(10, 2) == 5.0


def test_apply_discount() -> None:
    assert apply_discount(100.0, 0.2) == 80.0
'''


def _seed_buggy_workspace(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "calculator.py").write_text(_BUGGY_CALCULATOR, encoding="utf-8")
    (ws / "test_calculator.py").write_text(_TEST_CALCULATOR, encoding="utf-8")


@pytest.mark.asyncio
async def test_live_api_connection_and_streaming(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Verify real API connectivity and streaming deltas through RuntimeLLMConfig & OpenAICompatibleClient."""
    cfg = make_live_settings(live_llm_config, tmp_path / "conn.db")
    rt = RuntimeLLMConfig(cfg)
    probe = await rt.test_connection()
    assert probe["ok"] is True, probe
    assert probe["latency_ms"] >= 0

    client = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    chunks: list[str] = []

    async def on_delta(chunk: str) -> None:
        chunks.append(chunk)

    resp = await client.complete(
        messages=[{"role": "user", "content": "Reply with exactly: FORGE_OK"}],
        tools=[],
        on_delta=on_delta,
    )
    assert "FORGE_OK" in resp.content
    assert resp.prompt_tokens > 0
    assert resp.completion_tokens > 0
    assert "".join(chunks).strip() != ""


@pytest.mark.asyncio
async def test_live_api_agent_fixes_buggy_calculator_with_hitl(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM agent diagnoses buggy_calculator, gets HITL edit approval, patches code, and passes pytest."""
    ws = tmp_path / "calc_live"
    _seed_buggy_workspace(ws)

    store = SessionStore(tmp_path / "e2e.db")
    session = store.create_session(
        workspace=str(ws),
        provider="openai",
        model=live_llm_config.model,
    )

    events: list[AgentEvent] = []
    approval_requests: list[dict[str, Any]] = []

    async def on_event(ev: AgentEvent) -> None:
        events.append(ev)

    async def approve_all(req: dict[str, Any]) -> ApprovalResult:
        approval_requests.append(req)
        return ApprovalResult(approved=True, comment="Approved by live test")

    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    harness = AgentHarness(
        llm=llm,
        tools=build_default_registry(),
        sandbox=LocalSandbox(ws),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True)]),
        approval_manager=ApprovalManager(),
        max_steps=12,
    )

    result = await harness.run(
        session_id=session["id"],
        user_input="Run pytest, find and fix the bugs in calculator.py so all tests pass.",
        on_event=on_event,
        inline_approval_resolver=approve_all,
    )

    assert result.status == "completed", result
    assert len(approval_requests) >= 1
    event_types = [e.type for e in events]
    assert EventType.APPROVAL_REQUIRED in event_types
    assert EventType.APPROVAL_RESOLVED in event_types
    assert EventType.RUN_COMPLETED in event_types

    # Verify pytest actually passes on the workspace now
    sandbox = LocalSandbox(ws)
    check = await sandbox.run_command("python -m pytest -q", timeout=30)
    assert check.exit_code == 0, check.stdout + check.stderr

    stats = store.get_session_stats(session["id"])
    assert stats["llm_calls"] >= 2
    assert stats["tool_calls"] >= 2
    assert stats["total_tokens"] > 0


@pytest.mark.asyncio
async def test_live_api_explorer_subagent_readonly(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM ExplorerSubagent inspects buggy_calculator in an isolated read-only context."""
    ws = tmp_path / "calc_explore"
    _seed_buggy_workspace(ws)

    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    explorer = ExplorerSubagent(llm=llm, sandbox=LocalSandbox(ws), max_steps=5)
    res = await explorer.explore(task="Locate the bugs in calculator.py and summarize them concisely.")

    assert res.steps >= 1
    assert res.report.strip() != ""
    assert res.total_tokens > 0
    assert any("calculator" in f for f in res.files_inspected) or "calculator" in res.report.lower()


@pytest.mark.asyncio
async def test_live_api_fastapi_session_run_and_sse(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM run end-to-end through FastAPI /api/sessions, /runs, Plan Mode, and SSE stream."""
    ws = tmp_path / "calc_api"
    _seed_buggy_workspace(ws)

    cfg = make_live_settings(live_llm_config, tmp_path / "api_live.db", forge_max_steps=10)
    app = create_app(cfg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_sess = await client.post(
            "/api/sessions",
            json={
                "workspace": str(ws),
                "provider": "openai",
                "model": live_llm_config.model,
                "sandbox_mode": "local",
            },
        )
        assert r_sess.status_code == 200
        session_id = r_sess.json()["session"]["id"]

        r_run = await client.post(
            f"/api/sessions/{session_id}/runs",
            json={
                "prompt": "Read calculator.py and briefly list the bugs without editing any files.",
                "require_approval_for_edits": True,
                "plan_only": True,
            },
        )
        assert r_run.status_code == 200, r_run.text
        run_id = r_run.json()["run_id"]

        seen_events: list[str] = []
        async with client.stream("GET", f"/api/runs/{run_id}/events") as resp:
            assert resp.status_code == 200
            async for line in resp.aiter_lines():
                if line.startswith("event: "):
                    seen_events.append(line.removeprefix("event: ").strip())

        assert "run_started" in seen_events
        assert "run_completed" in seen_events

        detail = (await client.get(f"/api/sessions/{session_id}")).json()
        assert detail["stats"]["llm_calls"] >= 1
        assert detail["stats"]["total_tokens"] > 0


@pytest.mark.asyncio
async def test_live_api_eval_runner_clean_workspace_grade(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM EvalRunner executes bug-01-calculator and grades via clean-workspace-v1 holdout tests."""
    cfg = make_live_settings(live_llm_config, tmp_path / "eval_live.db", forge_max_steps=10)
    runner = EvalRunner(cfg, eval_dir=tmp_path / "eval_runs")

    events_seen: list[str] = []

    async def capture(ev: str, _payload: dict[str, Any]) -> None:
        events_seen.append(ev)

    summary = await runner.run_benchmark(
        strategy_ids=["full_harness"],
        task_ids=["bug-01-calculator"],
        provider="openai",
        model=live_llm_config.model,
        on_progress=capture,
    )

    assert "eval_started" in events_seen
    assert "eval_completed" in events_seen
    assert len(summary.outcomes) == 1
    outcome = summary.outcomes[0]
    assert outcome.passed is True, outcome.grader_output
    assert outcome.total_tokens > 0
    saved = runner.get_run(summary.eval_id)
    assert saved is not None
    assert saved["grading_protocol"] == "clean-workspace-v1"


def test_live_api_cli_headless_json_and_stream_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    live_llm_config: LiveLLMConfig,
) -> None:
    """Real LLM headless CLI (`forge run --headless --output-format json` & `stream-json`)."""
    ws = tmp_path / "ws_cli"
    ws.mkdir()
    (ws / "hello.py").write_text("def greet():\n    return 'hello'\n", encoding="utf-8")

    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "cli_live.db"))
    monkeypatch.setenv("OPENAI_API_KEY", live_llm_config.api_key)
    monkeypatch.setenv("OPENAI_BASE_URL", live_llm_config.base_url)
    monkeypatch.setenv("FORGE_MODEL", live_llm_config.model)

    runner = CliRunner()
    res_json = runner.invoke(
        cli_app,
        [
            "run",
            "--workspace", str(ws),
            "--provider", "openai",
            "--model", live_llm_config.model,
            "--headless",
            "--output-format", "json",
            "--auto-approve",
            "--bare",
        ],
        input="Read hello.py and state what greet() returns in one sentence.",
    )
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output.strip())
    assert data["status"] == "completed"
    assert data["session_id"]
    assert data["total_tokens"] > 0

    res_ndjson = runner.invoke(
        cli_app,
        [
            "run",
            "State the filename in this workspace in one sentence.",
            "--workspace", str(ws),
            "--provider", "openai",
            "--model", live_llm_config.model,
            "--output-format", "stream-json",
            "--auto-approve",
            "--bare",
        ],
    )
    assert res_ndjson.exit_code == 0, res_ndjson.output
    lines = [json.loads(ln) for ln in res_ndjson.output.strip().splitlines() if ln.strip()]
    ev_types = [ln["type"] for ln in lines]
    assert "run_started" in ev_types
    assert "run_completed" in ev_types


@pytest.mark.asyncio
async def test_live_api_rotating_python_benchmark_task(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Continuously rotates across all 12 Python Mini-SWE-Bench tasks (no repeats across consecutive runs)."""
    rot_file = REPO_ROOT / ".forge" / "live_pytest_rotation.json"
    seed_raw = os.getenv("FORGE_TEST_SEED")
    seed = int(seed_raw) if seed_raw and seed_raw.isdigit() else None
    picked = select_rotating_tasks(count=1, state_path=rot_file, language="python", seed=seed)
    assert len(picked) == 1
    task = picked[0]

    cfg = make_live_settings(live_llm_config, tmp_path / "rot_py.db", forge_max_steps=14)
    runner = EvalRunner(cfg, eval_dir=tmp_path / "eval_runs")
    summary = await runner.run_benchmark(
        strategy_ids=["adaptive_harness"],
        task_ids=[task.id],
        provider="openai",
        model=live_llm_config.model,
    )
    assert len(summary.outcomes) == 1
    outcome = summary.outcomes[0]
    assert outcome.passed is True, f"Rotating Python task {task.id} failed: {outcome.grader_output}"
    assert outcome.total_tokens > 0


@pytest.mark.asyncio
async def test_live_api_rotating_js_benchmark_task(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Continuously rotates across cross-language JavaScript/Node.js benchmark tasks (`node --test` + hidden tests)."""
    if not shutil.which("node"):
        pytest.skip("Node.js not available on host")
    rot_file = REPO_ROOT / ".forge" / "live_pytest_rotation.json"
    seed_raw = os.getenv("FORGE_TEST_SEED")
    seed = int(seed_raw) if seed_raw and seed_raw.isdigit() else None
    picked = select_rotating_tasks(count=1, state_path=rot_file, language="js", seed=seed)
    assert len(picked) == 1
    task = picked[0]

    cfg = make_live_settings(live_llm_config, tmp_path / "rot_js.db", forge_max_steps=14)
    runner = EvalRunner(cfg, eval_dir=tmp_path / "eval_runs")
    summary = await runner.run_benchmark(
        strategy_ids=["adaptive_harness"],
        task_ids=[task.id],
        provider="openai",
        model=live_llm_config.model,
    )
    assert len(summary.outcomes) == 1
    outcome = summary.outcomes[0]
    assert outcome.passed is True, f"Rotating JS task {task.id} failed: {outcome.grader_output}"
    assert outcome.total_tokens > 0


@pytest.mark.asyncio
async def test_live_api_git_inspect_plan_mode_and_secret_redaction(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM uses read-only `git_inspect` in Plan Mode while secret redaction scrubs credentials end-to-end."""
    repo = tmp_path / "git_live_repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "live@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeLive"], cwd=repo, check=True, capture_output=True)
    (repo / "service.py").write_text("TIMEOUT = 10\n", encoding="utf-8")
    fake_secret = "sk-proj-LiveRedactionTestSecret1234567890"
    (repo / "notes.txt").write_text(f"service=api\nOPENAI_API_KEY={fake_secret}\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "seed repo"], cwd=repo, check=True, capture_output=True)
    (repo / "service.py").write_text("TIMEOUT = 30\n", encoding="utf-8")

    store = SessionStore(tmp_path / "live_redact.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    harness = AgentHarness(
        llm=llm,
        tools=build_default_registry(),
        sandbox=LocalSandbox(repo),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True, plan_only=True)]),
        max_steps=8,
    )
    res = await harness.run(
        sess["id"],
        "Use git_inspect (action='diff') to inspect uncommitted changes and read_file on notes.txt, then summarize concisely.",
    )
    assert res.status == "completed", res
    assert "30" in res.final_answer or "TIMEOUT" in res.final_answer
    # Raw secret must NEVER appear in persisted messages or final LLM answer!
    assert fake_secret not in res.final_answer
    for msg in store.get_messages(sess["id"]):
        assert fake_secret not in str(msg.get("content") or "")


@pytest.mark.asyncio
async def test_live_api_yaml_recipe_with_verify_gate_and_self_heal(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM executes a 2-stage YAML Recipe (plan -> code + pytest verify_cmd + max_retries)."""
    from forge_agent.core.recipes import parse_recipe_yaml, run_recipe

    ws = tmp_path / "recipe_ws"
    _seed_buggy_workspace(ws)
    recipe_yaml = """
name: live-bugfix-pipeline
description: Two-stage diagnose and fix workflow with deterministic pytest verify gate.
parameters:
  - name: target_file
    required: true
steps:
  - id: diagnose
    mode: plan
    max_steps: 4
    prompt: "Read {{target_file}} and test_calculator.py and briefly state the two bugs without editing."
  - id: fix
    mode: code
    max_steps: 8
    max_retries: 1
    verify_cmd: "python -m pytest -q"
    prompt: "Fix both bugs in {{target_file}} so pytest passes."
"""
    spec = parse_recipe_yaml(recipe_yaml)
    cfg = make_live_settings(live_llm_config, tmp_path / "recipe.db")
    store = SessionStore(tmp_path / "recipe.db")
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    res = await run_recipe(
        spec,
        params={"target_file": "calculator.py"},
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(ws),
        store=store,
        auto_approve=True,
    )
    assert res.status == "completed", res.to_dict()
    assert len(res.step_outcomes) == 2
    assert res.step_outcomes[1].verify_exit_code == 0
    assert res.total_tokens > 0


@pytest.mark.asyncio
async def test_live_api_stdio_mcp_demo_server_tool_call(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM connects to the bundled Stdio MCP server and invokes `mcp__demo_inspector__repo_metrics`."""
    import sys

    from forge_agent.core.factory import assemble_harness
    from forge_agent.mcp.client import MCPServerConfig
    from forge_agent.mcp.manager import MCPManager

    ws = tmp_path / "mcp_ws"
    _seed_buggy_workspace(ws)

    mcp_mgr = MCPManager()
    demo_script = REPO_ROOT / "examples" / "mcp_demo_server.py"
    await mcp_mgr.connect_server(
        MCPServerConfig(
            name="demo-inspector",
            transport="stdio",
            command=sys.executable,
            args=[str(demo_script)],
        )
    )
    try:
        cfg = make_live_settings(live_llm_config, tmp_path / "mcp_live.db", forge_max_steps=6)
        store = SessionStore(tmp_path / "mcp_live.db")
        sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
        llm = OpenAICompatibleClient(
            api_key=live_llm_config.api_key,
            base_url=live_llm_config.base_url,
            model=live_llm_config.model,
            temperature=0.0,
        )
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=LocalSandbox(ws),
            store=store,
            approvals=ApprovalManager(),
            require_approval_for_edits=False,
            mcp_manager=mcp_mgr,
            enable_explorer=False,
        )
        res = await harness.run(
            sess["id"],
            f"Call the MCP tool `mcp__demo_inspector__repo_metrics` on workspace_path='{ws}' and report the file count.",
        )
        assert res.status == "completed", res
        traces = store.get_traces(sess["id"])
        assert any(t["kind"] == "mcp" and t["status"] == "ok" for t in traces), traces
    finally:
        await mcp_mgr.close_all()


@pytest.mark.asyncio
async def test_live_api_worker_subagent_isolated_git_worktree(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM WorkerSubagent fixes calculator.py inside an isolated Git Worktree, leaving main tree untouched."""
    from forge_agent.core.subagent import WorkerSubagent
    from forge_agent.sandbox.worktree import remove_worktree

    repo = tmp_path / "wt_repo"
    _seed_buggy_workspace(repo)
    original_calc = (repo / "calculator.py").read_text(encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "wt@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeWT"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init buggy calc"], cwd=repo, check=True, capture_output=True)

    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    worker = WorkerSubagent(llm=llm, sandbox=LocalSandbox(repo), max_steps=10)
    res = await worker.execute_task(
        task="Run pytest, fix both bugs in calculator.py so all tests pass.",
        use_worktree=True,
        branch_name="live-wt-fix",
    )
    try:
        assert res.worktree_path and Path(res.worktree_path).is_dir()
        assert res.total_tokens > 0
        # Main working tree MUST remain 100% untouched!
        assert (repo / "calculator.py").read_text(encoding="utf-8") == original_calc
        # Isolated worktree MUST pass pytest!
        wt_check = await LocalSandbox(Path(res.worktree_path)).run_command("python -m pytest -q", timeout=20)
        assert wt_check.exit_code == 0, wt_check.stdout + wt_check.stderr
    finally:
        if res.worktree_path:
            await remove_worktree(repo, res.worktree_path, force=True)
