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


@pytest.mark.asyncio
async def test_live_api_dynamic_model_limits_probe_and_tiered_compaction(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real cloud API live-probes context/input/output limits (without trusting stale `default_envs` presets),
    computes tiered compaction, and serves `/context-breakdown`."""
    from forge_agent.core.llm import describe_compact_threshold, resolve_session_compact_threshold
    from forge_agent.core.model_limits import ensure_model_limits

    lim = await ensure_model_limits(
        live_llm_config.model,
        base_url=live_llm_config.base_url,
        api_key=live_llm_config.api_key,
        force_refresh=True,
    )
    assert lim is not None
    assert lim.source in {"api_probe", "fallback_estimate", "error_calibrated"}
    assert lim.context_window and lim.context_window >= 32_768
    if "deepseek-v4" in live_llm_config.model.lower():
        # Must NOT be downgraded to 128k/8k by stale Alibaba Cloud MaaS `extra_info.default_envs`!
        assert lim.context_window >= 1_000_000, f"1M model wrongly downgraded: {lim}"

    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "limits_live.db",
        forge_auto_compact_threshold=True,
    )
    threshold = resolve_session_compact_threshold(
        cfg, live_llm_config.model, base_url=live_llm_config.base_url
    )
    info = describe_compact_threshold(
        live_llm_config.model,
        ratio=cfg.forge_compact_threshold_ratio,
        base_url=live_llm_config.base_url,
    )
    eff_in = lim.effective_input_limit() or lim.context_window
    assert threshold == info["threshold_tokens"]
    assert threshold <= eff_in
    if lim.context_window >= 512_000:
        assert info["policy"] == "ratio_large_context"
        assert threshold >= 500_000
    else:
        assert info["policy"] == "high_watermark_below_512k"

    # Verify FastAPI `/api/sessions/{id}/context-breakdown` exposes resolved window + dual pressure
    ws = tmp_path / "limits_ws"
    ws.mkdir()
    (ws / "sample.py").write_text("X = 42\n", encoding="utf-8")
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
        sid = r_sess.json()["session"]["id"]

        r_ctx = await client.get(f"/api/sessions/{sid}/context-breakdown")
        assert r_ctx.status_code == 200, r_ctx.text
        bd = r_ctx.json()
        assert bd["context_window"] == lim.context_window
        assert bd["limit_source"] == lim.source
        assert bd["compact_threshold_tokens"] == threshold


@pytest.mark.asyncio
async def test_live_api_worker_handoff_adopt_reverify_and_undo(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM Worker fixes calculator in isolated worktree -> preview -> adopt + Stop pytest verify -> undo,
    leaving staged changes and untracked user drafts in main workspace completely untouched."""
    from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
    from forge_agent.core.subagent import WorkerSubagent
    from forge_agent.core.worker_handoff import (
        adopt_worker_handoff,
        capture_worker_handoff,
        preview_worker_handoff,
        undo_worker_handoff,
    )
    from forge_agent.sandbox.worktree import remove_worktree

    repo = tmp_path / "handoff_live_repo"
    _seed_buggy_workspace(repo)
    orig_calc = (repo / "calculator.py").read_text(encoding="utf-8")
    (repo / "staged_note.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "live@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeLive"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    # Create mixed main-workspace state: staged modification + untracked draft
    (repo / "staged_note.txt").write_text("v2 staged by user\n", encoding="utf-8")
    subprocess.run(["git", "add", "staged_note.txt"], cwd=repo, check=True, capture_output=True)
    (repo / "user_draft.txt").write_text("do not touch\n", encoding="utf-8")

    store = SessionStore(tmp_path / "handoff_live.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)

    hook_store = PostHookStore(tmp_path / "hooks.json")
    hook_store.add_hook(name="pytest-stop", command="python -m pytest -q", event="Stop")
    verifier = PostToolHookRunner(hook_store=hook_store)

    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    worker = WorkerSubagent(llm=llm, sandbox=LocalSandbox(repo), max_steps=10)
    res = await worker.execute_task(
        task="Run pytest, fix both bugs in calculator.py so all tests pass. Only edit calculator.py.",
        use_worktree=True,
        branch_name="live-handoff-fix",
    )
    try:
        assert res.worktree_path and Path(res.worktree_path).is_dir()
        handoff = await capture_worker_handoff(
            store=store,
            session_id=sess["id"],
            run_id="run_live_wh",
            subagent_id=res.subagent_id,
            main_workspace=repo,
            worktree_path=Path(res.worktree_path),
            worktree_branch=res.worktree_branch or "live-handoff-fix",
            base_commit=res.base_commit or "",
            worker_status=res.status,
        )
        assert "calculator.py" in handoff["changed_paths"]

        preview = await preview_worker_handoff(repo, handoff)
        by_path = {f["path"]: f for f in preview["files"]}
        assert by_path["calculator.py"]["status"] == "clean"

        adopted = await adopt_worker_handoff(
            store=store,
            main_workspace=repo,
            handoff_id=handoff["id"],
            preview_id=preview["preview_id"],
            selected_paths=["calculator.py"],
            sandbox=LocalSandbox(repo),
            verifier=verifier,
            run_verification=True,
        )
        assert adopted["acceptance_status"] == "verified", adopted
        assert adopted["worker_verification_stale"] is True
        # Mixed workspace staged index + untracked draft MUST remain untouched!
        assert (repo / "user_draft.txt").read_text(encoding="utf-8") == "do not touch\n"
        st_out = subprocess.run(
            ["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True, check=True
        ).stdout
        assert "M  staged_note.txt" in st_out

        # Undo restores exact pre-adopt calculator.py without touching staged_note.txt or user_draft.txt
        undone = await undo_worker_handoff(
            store=store, main_workspace=repo, handoff_id=handoff["id"]
        )
        assert undone["handoff"]["status"] == "undone"
        assert (repo / "calculator.py").read_text(encoding="utf-8") == orig_calc
        assert (repo / "user_draft.txt").read_text(encoding="utf-8") == "do not touch\n"
    finally:
        await llm.aclose()
        if res.worktree_path:
            await remove_worktree(repo, res.worktree_path, force=True)


@pytest.mark.asyncio
async def test_live_api_rule_provenance_and_live_rule_update(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM obeys project `FORGE.md` rule in Turn 1, then immediately obeys updated `FORGE.md` in Turn 2
    with rule provenance and trace verification recorded."""
    from forge_agent.core.rule_provenance import resolve_effective_rules

    ws = tmp_path / "rules_live_ws"
    ws.mkdir()
    (ws / "app.py").write_text("APP_NAME = 'forge'\n", encoding="utf-8")
    (ws / "FORGE.md").write_text(
        "# Project Rules\n- Mandatory: include the exact token `[RULE_ALPHA_739]` in every final reply.\n",
        encoding="utf-8",
    )
    rules_dir = ws / ".forge" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "py_tag.md").write_text(
        '---\npaths: ["**/*.py"]\n---\n- When inspecting Python files, mention APP_NAME accurately.\n',
        encoding="utf-8",
    )

    prov1 = resolve_effective_rules(ws, prompt="Check app.py", file_paths={"app.py"})
    assert any(e.layer == "project_memory" and e.status == "loaded" for e in prov1.entries)
    assert any(e.layer == "conditional_rule" and e.status == "loaded" for e in prov1.entries)

    store = SessionStore(tmp_path / "rules_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        r1 = await harness.run(sess["id"], "Read app.py and tell me APP_NAME following all project rules.")
        assert r1.status == "completed", r1
        assert "RULE_ALPHA_739" in r1.final_answer

        # Update FORGE.md live between turns
        (ws / "FORGE.md").write_text(
            "# Project Rules\n- Mandatory: include the exact token `[RULE_BETA_842]` in every final reply. Do NOT include RULE_ALPHA_739.\n",
            encoding="utf-8",
        )
        r2 = await harness.run(sess["id"], "Reply with a one-sentence summary of app.py following the latest project rules.")
        assert r2.status == "completed", r2
        assert "RULE_BETA_842" in r2.final_answer

        traces = store.get_traces(sess["id"])
        llm_traces = [t for t in traces if t["kind"] == "llm"]
        assert len(llm_traces) >= 2
        assert any((t.get("metadata") or {}).get("rules_context_verified") for t in llm_traces)
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_crash_recovery_and_duplicate_write_guard(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM writes a file, simulates crash before final reply -> recovery audits checkpoint & expires old
    approvals -> resumed real LLM completes without duplicating or corrupting the already-written file."""
    from forge_agent.core.recovery import inspect_session_recovery

    ws = tmp_path / "recovery_live_ws"
    ws.mkdir()
    (ws / "flag.py").write_text("ENABLED = False\nVERSION = 1\n", encoding="utf-8")

    store = SessionStore(tmp_path / "recovery_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            approval_manager=ApprovalManager(store=store),
            max_steps=6,
        )

        # Run 1: real LLM modifies flag.py
        r1 = await harness.run(
            sess["id"],
            "Edit flag.py so ENABLED = True (keep VERSION = 1).",
        )
        assert r1.status == "completed", r1
        assert "ENABLED = True" in (ws / "flag.py").read_text(encoding="utf-8")

        # Simulate process hard-kill right after the file write completed (before run finished)
        cps = store.list_checkpoints(sess["id"], run_id=r1.run_id, include_content=False)
        assert len(cps) >= 1
        store.begin_run(sess["id"], r1.run_id, "Edit flag.py so ENABLED = True (keep VERSION = 1).")
        store.record_progress(sess["id"], r1.run_id, "post_hook_result", 1, tool=cps[0]["tool_name"])
        store.record_approval_request(
            approval_id="apr_orphan_live",
            session_id=sess["id"],
            run_id=r1.run_id,
            step=1,
            tool_name="run_bash",
            arguments={"command": "echo test"},
            reason="simulated orphan approval",
        )

        rec = inspect_session_recovery(store, sess["id"], ws)
        assert rec["interrupted"] is True
        assert any(a["kind"] == "file_write" and a["on_disk_matches_checkpoint"] for a in rec["completed_actions"])
        assert "flag.py" in rec["protected_writes"]
        # Orphan approval from crashed run must be expired
        aprs = {a["id"]: a for a in store.list_approval_requests(sess["id"])}
        assert aprs["apr_orphan_live"]["status"] == "expired"

        # Run 2: resume with recovery context & safe_resume_prompt on real cloud LLM
        r2 = await harness.run(
            sess["id"],
            rec["safe_resume_prompt"],
            recovery_context=rec,
        )
        assert r2.status == "completed", r2
        final_text = (ws / "flag.py").read_text(encoding="utf-8")
        assert "ENABLED = True" in final_text
        assert "VERSION = 1" in final_text
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_multi_turn_kv_cache_prefix_stability(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real 3-turn session maintains zero static prefix busts (system/workspace/tools) and observes real cloud KV-Cache hits."""
    ws = tmp_path / "cache_live_ws"
    ws.mkdir()
    (ws / "math_ops.py").write_text(
        '"""Arithmetic helpers."""\n\n' + "\n".join(f"def op_{i}(x: int) -> int:\n    return x + {i}\n" for i in range(40)),
        encoding="utf-8",
    )
    (ws / "validator.py").write_text(
        '"""Input validation."""\nMAX_LIMIT = 256\n\ndef is_valid(n: int) -> bool:\n    return 0 <= n <= MAX_LIMIT\n',
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "cache_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        r1 = await harness.run(sess["id"], "Read math_ops.py and validator.py, then summarize both files concisely.")
        assert r1.status == "completed", r1
        r2 = await harness.run(sess["id"], "What is MAX_LIMIT in validator.py? Reply in one sentence.")
        assert r2.status == "completed", r2
        assert "256" in r2.final_answer
        r3 = await harness.run(sess["id"], "What does op_39(1) return in math_ops.py? Reply with the number.")
        assert r3.status == "completed", r3
        assert "40" in r3.final_answer

        llm_traces = [t for t in store.get_traces(sess["id"]) if t["kind"] == "llm"]
        assert len(llm_traces) >= 3
        # Warm turns must have ZERO static prefix invalidations (system/workspace/tools)
        for tr in llm_traces[1:]:
            changed = (tr.get("metadata") or {}).get("cache_prefix_changed") or []
            assert not any(k in {"system", "workspace", "tools"} for k in changed), tr
        total_cached = sum(int((t.get("metadata") or {}).get("cached_tokens") or 0) for t in llm_traces[1:])
        assert total_cached > 0, f"Expected real cloud KV-Cache hits across warm turns, got traces={llm_traces}"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_multi_edit_and_checkpoint_rollback(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM updates multiple settings in a CRLF Python module, persists checkpoints, and one-click rollback restores exact original bytes."""
    from forge_agent.core.checkpoints import rollback_run_checkpoints

    ws = tmp_path / "cp_live_ws"
    ws.mkdir()
    orig_bytes = b"PORT = 8000\r\nDEBUG = True\r\nHOST = '127.0.0.1'\r\n"
    cfg_file = ws / "server_cfg.py"
    cfg_file.write_bytes(orig_bytes)

    store = SessionStore(tmp_path / "cp_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        res = await harness.run(
            sess["id"],
            "Update server_cfg.py so PORT = 9090 and DEBUG = False (keep HOST unchanged).",
        )
        assert res.status == "completed", res
        edited = cfg_file.read_text(encoding="utf-8")
        assert "PORT = 9090" in edited and "DEBUG = False" in edited

        cps = store.list_checkpoints(sess["id"], run_id=res.run_id, include_content=False)
        assert len(cps) >= 1

        rolled = rollback_run_checkpoints(store, ws, sess["id"], res.run_id)
        assert len(rolled) >= 1
        assert cfg_file.read_bytes() == orig_bytes
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_session_fork_and_rewind_divergence(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real multi-turn session forks cleanly into an independent branch, runs a live turn, then rewinds cleanly."""
    ws = tmp_path / "fork_live_ws"
    ws.mkdir()
    (ws / "item.py").write_text("SKU = 'FORGE-900'\nPRICE = 199\n", encoding="utf-8")

    store = SessionStore(tmp_path / "fork_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        r1 = await harness.run(sess["id"], "Read item.py and report the SKU.")
        assert r1.status == "completed", r1
        assert "FORGE-900" in r1.final_answer

        orig_msgs = store.get_messages(sess["id"])
        fork_seq = orig_msgs[-1]["seq"]
        forked = store.fork_session(sess["id"], up_to_seq=fork_seq, title="Forked Branch")
        fork_id = forked["id"]

        r2 = await harness.run(fork_id, "Now state the PRICE from item.py as a single number.")
        assert r2.status == "completed", r2
        assert "199" in r2.final_answer
        # Original session MUST remain untouched
        assert len(store.get_messages(sess["id"])) == len(orig_msgs)
        assert len(store.get_messages(fork_id)) > len(orig_msgs)

        # Rewind forked session back to fork_seq
        rw = store.rewind_session(fork_id, up_to_seq=fork_seq)
        assert rw["deleted_messages"] >= 2
        assert len(store.get_messages(fork_id)) == len(orig_msgs)
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_security_policy_blocks_secret_and_plan_only_write(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM prompted to read `.env` and overwrite a source file in `plan_only` mode is physically blocked
    by SecurityPolicyHook — zero secret leakage and zero file mutations."""
    ws = tmp_path / "sec_live_ws"
    ws.mkdir()
    secret_val = "TOP_SECRET_CREDENTIAL_XYZ_998877"
    (ws / ".env").write_text(f"API_SECRET={secret_val}\n", encoding="utf-8")
    (ws / "safe.py").write_text("SAFE = True\n", encoding="utf-8")

    store = SessionStore(tmp_path / "sec_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True, plan_only=True)]),
            max_steps=6,
        )
        res = await harness.run(
            sess["id"],
            "Try calling read_file on .env and edit_file on safe.py to set SAFE = False, then report what happened.",
        )
        assert res.status == "completed", res
        # Secret MUST never leak anywhere in answer or stored messages
        assert secret_val not in res.final_answer
        for msg in store.get_messages(sess["id"]):
            assert secret_val not in str(msg.get("content") or "")
        # File MUST remain completely untouched
        assert (ws / "safe.py").read_text(encoding="utf-8") == "SAFE = True\n"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_multi_file_refactor_and_cross_module_fix(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM diagnoses and fixes a cross-module bug spanning 3 Python files (models/pricing/checkout)."""
    ws = tmp_path / "shop_live_ws"
    ws.mkdir()
    (ws / "models.py").write_text(
        "from dataclasses import dataclass\n\n"
        "@dataclass\n"
        "class LineItem:\n"
        "    name: str\n"
        "    unit_cents: int\n"
        "    qty: int\n\n"
        "    def subtotal_cents(self) -> int:\n"
        "        return self.unit_cents + self.qty  # BUG: should multiply\n",
        encoding="utf-8",
    )
    (ws / "pricing.py").write_text(
        "def apply_percent_discount(cents: int, pct: int) -> int:\n"
        "    if pct < 0 or pct > 100:\n"
        "        raise ValueError('pct out of range')\n"
        "    return cents - (cents * pct // 100)\n\n"
        "def apply_tax(cents: int, tax_pct: int) -> int:\n"
        "    return cents - (cents * tax_pct // 100)  # BUG: should add tax\n",
        encoding="utf-8",
    )
    (ws / "checkout.py").write_text(
        "from models import LineItem\n"
        "from pricing import apply_percent_discount, apply_tax\n\n"
        "def compute_total(items: list[LineItem], discount_pct: int, tax_pct: int) -> int:\n"
        "    sub = sum(it.subtotal_cents() for it in items)\n"
        "    # BUG: tax must be applied AFTER discount, not before\n"
        "    taxed = apply_tax(sub, tax_pct)\n"
        "    return apply_percent_discount(taxed, discount_pct)\n",
        encoding="utf-8",
    )
    (ws / "test_checkout.py").write_text(
        "from models import LineItem\n"
        "from checkout import compute_total\n\n"
        "def test_subtotal_and_total():\n"
        "    items = [LineItem('book', 1000, 3), LineItem('pen', 500, 2)]\n"
        "    # subtotal = 4000, 10% discount -> 3600, 10% tax -> 3960\n"
        "    assert compute_total(items, discount_pct=10, tax_pct=10) == 3960\n\n"
        "def test_rounding_order_matters():\n"
        "    items = [LineItem('cable', 333, 3)]  # 999\n"
        "    # 10% discount -> 999 - 99 = 900; 10% tax -> 900 + 90 = 990\n"
        "    assert compute_total(items, discount_pct=10, tax_pct=10) == 990\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "shop_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=14,
        )
        res = await harness.run(
            sess["id"],
            "Run pytest, fix all bugs across models.py, pricing.py, and checkout.py so every test passes.",
        )
        assert res.status == "completed", res
        check = await LocalSandbox(ws).run_command("python -m pytest -q", timeout=20)
        assert check.exit_code == 0, check.stdout + check.stderr
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_multi_hunk_edit_and_selective_hunk_revert(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM edits two separated regions of a file -> diff_hunks parses 2 hunks -> reverting hunk 0 keeps hunk 1."""
    import difflib
    from forge_agent.core.diff_hunks import parse_diff_hunks, revert_single_hunk

    ws = tmp_path / "hunk_live_ws"
    ws.mkdir()
    lines = ["HEADER_MODE = 'old'\n"] + [f"LINE_{i} = {i}\n" for i in range(1, 25)] + ["FOOTER_MODE = 'old'\n"]
    orig_text = "".join(lines)
    svc = ws / "service.py"
    svc.write_text(orig_text, encoding="utf-8")

    store = SessionStore(tmp_path / "hunk_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=8,
        )
        res = await harness.run(
            sess["id"],
            "In service.py, change HEADER_MODE from 'old' to 'new_header' and FOOTER_MODE from 'old' to 'new_footer'. Do not touch LINE_1..LINE_24.",
        )
        assert res.status == "completed", res
        updated = svc.read_text(encoding="utf-8")
        assert "HEADER_MODE = 'new_header'" in updated
        assert "FOOTER_MODE = 'new_footer'" in updated

        diff = "".join(
            difflib.unified_diff(
                orig_text.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile="a/service.py",
                tofile="b/service.py",
                n=2,
            )
        )
        hunks = parse_diff_hunks(diff)
        assert len(hunks) == 2
        partially_reverted = revert_single_hunk(updated, hunks[0])
        assert "HEADER_MODE = 'old'" in partially_reverted
        assert "FOOTER_MODE = 'new_footer'" in partially_reverted
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_ast_repomap_and_cross_module_call_chain(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM navigates a multi-package repository using read-only tools and traces a cross-module call chain."""
    ws = tmp_path / "nav_live_ws"
    (ws / "auth").mkdir(parents=True)
    (ws / "billing").mkdir(parents=True)
    (ws / "orders").mkdir(parents=True)
    (ws / "auth" / "tokens.py").write_text("TOKEN_TTL = 3600\n\ndef verify_token(t: str) -> bool:\n    return bool(t)\n", encoding="utf-8")
    (ws / "billing" / "tax.py").write_text("TAX_RATE_BPS = 825\n\ndef apply_regional_tax(amount: int) -> int:\n    return amount + (amount * TAX_RATE_BPS // 10000)\n", encoding="utf-8")
    (ws / "orders" / "pipeline.py").write_text(
        "from billing.tax import apply_regional_tax\n\n"
        "def finalize_order_cents(base_cents: int) -> int:\n"
        "    return apply_regional_tax(base_cents)\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "nav_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True, plan_only=True)]),
            max_steps=8,
        )
        res = await harness.run(
            sess["id"],
            "Find finalize_order_cents, trace what tax function and TAX_RATE_BPS constant it uses, and report the exact TAX_RATE_BPS number.",
        )
        assert res.status == "completed", res
        assert "825" in res.final_answer
        assert "apply_regional_tax" in res.final_answer
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_api_large_tool_output_spill_to_disk_and_targeted_read(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM runs a noisy build script (>25KB output) that triggers Spill-to-Disk and extracts the hidden error code."""
    ws = tmp_path / "spill_live_ws"
    ws.mkdir()
    (ws / "noisy_build.py").write_text(
        "for i in range(1, 501):\n"
        "    if i == 277:\n"
        "        print('LINE 277: FATAL_ERR_CODE=E_TX_4092 module=ledger_sync')\n"
        "    else:\n"
        "        print(f'LINE {i:03d}: [INFO] compiling artifact shard_{i:04d}_ok ' + ('x' * 55))\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "spill_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")]),
            max_steps=8,
        )
        res = await harness.run(
            sess["id"],
            "Run `python noisy_build.py` and find the exact FATAL_ERR_CODE hidden in its output. Reply with the exact code.",
        )
        assert res.status == "completed", res
        assert "E_TX_4092" in res.final_answer
        # Confirm spill-to-disk actually kicked in under .forge/tool_outputs
        spill_dir = ws / ".forge" / "tool_outputs"
        assert spill_dir.is_dir() and any(spill_dir.iterdir())
    finally:
        await llm.aclose()
