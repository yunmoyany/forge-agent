"""Wave B regression tests covering SSE replay race, graceful shutdown, task cleanup,
cancel/session exclusivity, desktop/data-dir config, OTel lock safety, TPM rate limiting,
approval/CSRF/MCP/FS hardening (R1-R8).
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import _EvalChannel, _RunChannel, create_app
from forge_agent.config import Settings, get_settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.ratelimit import TenantRateLimiter, normalize_tenant_id
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.desktop_entry import _build_parser, _build_server, _ensure_safe_stdio
from forge_agent.mcp.client import MCPServerConfig
from forge_agent.mcp.manager import MCPManager


# ---------------------------------------------------------------------------
# R1: SSE history replay race must never drop terminal events
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_r1_sse_replay_race_delivers_terminal_event() -> None:
    # 1. _RunChannel: publish terminal RUN_COMPLETED while subscriber is mid-replay
    ch = _RunChannel("run_r1")
    await ch.publish(AgentEvent(type=EventType.STEP_STARTED, session_id="s1", run_id="run_r1", step=1, payload={}))
    await ch.publish(AgentEvent(type=EventType.LLM_DELTA, session_id="s1", run_id="run_r1", step=1, payload={"delta": "hi"}))

    sub = ch.subscribe(after_id=0, heartbeat_sec=0.2)
    first = await sub.__anext__()
    assert first is not None and first[0] == 1

    # Concurrently publish terminal event BEFORE subscriber finishes initial snapshot loop
    await ch.publish(
        AgentEvent(
            type=EventType.RUN_COMPLETED,
            session_id="s1",
            run_id="run_r1",
            step=1,
            payload={"status": "completed"},
        )
    )
    assert ch.done is True

    rest = [item async for item in sub if item is not None]
    received_ids = [first[0], *[ev_id for ev_id, _ in rest]]
    received_types = [first[1].type, *[ev.type for _, ev in rest]]
    assert received_ids == [1, 2, 3]
    assert EventType.RUN_COMPLETED in received_types

    # 2. _EvalChannel: same race test
    ech = _EvalChannel("eval_r1")
    await ech.publish("eval_started", {"eval_id": "eval_r1"})
    await ech.publish("task_progress", {"step": 1})

    esub = ech.subscribe(after_id=0, heartbeat_sec=0.2)
    e1 = await esub.__anext__()
    assert e1 is not None and e1[0] == 1

    await ech.publish("eval_completed", {"eval_id": "eval_r1"})
    erest = [item async for item in esub if item is not None]
    enames = [e1[1], *[name for _, name, _ in erest]]
    assert enames == ["eval_started", "task_progress", "eval_completed"]


# ---------------------------------------------------------------------------
# R2: Graceful shutdown closes open SSE channels + windowless stdio safety
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_r2_graceful_shutdown_unblocks_sse_and_windowless_stdio(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "forge.db"))
    app = create_app(cfg)

    # Register an open SSE channel & subscriber waiting on events
    ch = _RunChannel("run_sse_open")
    app.state.channels["run_sse_open"] = ch
    received: list[Any] = []

    async def _consumer() -> None:
        async for item in ch.subscribe(after_id=0, heartbeat_sec=5.0):
            received.append(item)

    consumer_task = asyncio.create_task(_consumer())
    await asyncio.sleep(0.02)
    assert not consumer_task.done()

    # Build desktop server & trigger handle_exit -> must immediately unblock SSE!
    args = _build_parser().parse_args(["--port", "19999"])
    server = _build_server(app, args)
    assert server.config.timeout_graceful_shutdown == 3
    server.handle_exit(2, None)
    await asyncio.wait_for(consumer_task, timeout=1.0)
    assert ch.done is True

    # Windowless stdio (sys.stdout=None, sys.stderr=None) must not crash
    orig_out, orig_err = sys.stdout, sys.stderr
    try:
        monkeypatch.setattr(sys, "stdout", None)
        monkeypatch.setattr(sys, "stderr", None)
        use_colors = _ensure_safe_stdio()
        assert use_colors is False
        assert sys.stdout is not None and sys.stderr is not None
    finally:
        if sys.stdout is not None and sys.stdout is not orig_out:
            sys.stdout.close()
        if sys.stderr is not None and sys.stderr is not orig_err:
            sys.stderr.close()
        monkeypatch.setattr(sys, "stdout", orig_out)
        monkeypatch.setattr(sys, "stderr", orig_err)


# ---------------------------------------------------------------------------
# R3: Unstarted cancelled run/eval tasks clean up state & close LLM client
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_r3_unstarted_cancelled_run_task_cleans_up_state_and_llm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "forge.db"),
        forge_default_workspace=str(tmp_path),
    )
    app = create_app(cfg)
    llm_closed = {"count": 0}

    class _FakeLLM:
        model = "fake-model"
        base_url = "https://fake.test"
        raw_base_url = "https://fake.test"

        async def complete(self, *args: Any, **kwargs: Any) -> Any:
            await asyncio.sleep(10)

        async def aclose(self) -> None:
            llm_closed["count"] += 1

    def _fake_role_clients(**kw: Any) -> tuple[dict[str, Any], list[Any]]:
        fake = _FakeLLM()
        return {"main": fake}, [fake]

    monkeypatch.setattr(app.state.llm_config, "build_role_clients", _fake_role_clients)

    sess = app.state.store.create_session(workspace=str(tmp_path), title="r3")
    sid = sess["id"]

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as ac:
        r = await ac.post(f"/api/sessions/{sid}/runs", json={"prompt": "do something"})
        assert r.status_code == 200
        run_id = r.json()["run_id"]
        # Cancel immediately (even before/right as task starts)
        task = app.state.active_run_tasks.get(run_id)
        if task is not None:
            task.cancel()
        await asyncio.sleep(0.05)

    assert sid not in app.state.active_session_runs
    assert run_id not in app.state.active_run_tasks
    assert app.state.channels[run_id].done is True
    assert llm_closed["count"] == 1


# ---------------------------------------------------------------------------
# R4: Cancel timeout refuses hard delete (409) + per-session op exclusivity
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_r4_cancel_timeout_returns_409_and_session_lock_blocks_concurrent_ops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "forge.db"),
        forge_default_workspace=str(tmp_path),
    )
    app = create_app(cfg)
    sess = app.state.store.create_session(workspace=str(tmp_path), title="r4")
    sid = sess["id"]

    # Create a stubborn task that ignores cancellation until released
    release = asyncio.Event()

    async def _stubborn() -> None:
        while not release.is_set():
            try:
                await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                if release.is_set():
                    break

    stubborn_task = asyncio.create_task(_stubborn())
    app.state.active_run_tasks["run_stubborn"] = stubborn_task
    app.state.active_session_runs[sid] = "run_stubborn"

    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as ac:
            r_del = await ac.delete(f"/api/sessions/{sid}")
            assert r_del.status_code == 409
            # Session must still exist in SQLite!
            assert app.state.store.get_session(sid) is not None
    finally:
        release.set()
        stubborn_task.cancel()
        await asyncio.gather(stubborn_task, return_exceptions=True)


# ---------------------------------------------------------------------------
# R5: --data-dir without --desktop & desktop missing .env ignores CWD .env
# ---------------------------------------------------------------------------
def test_r5_data_dir_without_desktop_and_desktop_ignores_cwd_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. FORGE_DATA_DIR works even when FORGE_DESKTOP_MODE=0
    custom_data = tmp_path / "custom_data"
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "0")
    monkeypatch.setenv("FORGE_DATA_DIR", str(custom_data))
    cfg = Settings(_env_file=None)
    assert cfg.resolved_db_path() == custom_data / "forge.db"

    # 2. Desktop mode with NO <app_data_dir>/.env must NOT read CWD's .env
    fake_cwd = tmp_path / "repo_cwd"
    fake_cwd.mkdir()
    (fake_cwd / ".env").write_text("FORGE_API_TOKEN=leaked-cwd-token\n", encoding="utf-8")
    empty_app_data = tmp_path / "desktop_empty_data"
    empty_app_data.mkdir()

    monkeypatch.chdir(fake_cwd)
    monkeypatch.delenv("FORGE_API_TOKEN", raising=False)
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "1")
    monkeypatch.setenv("FORGE_DATA_DIR", str(empty_app_data))
    desktop_cfg = get_settings()
    assert desktop_cfg.forge_api_token == ""


# ---------------------------------------------------------------------------
# R6: OTelSpanExporter thread-safe rotation & OSError never crashes agent
# ---------------------------------------------------------------------------
def test_r6_otel_exporter_thread_safe_rotation_and_oserror_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jsonl = tmp_path / "otel.jsonl"
    exp = OTelSpanExporter(jsonl_path=jsonl, max_file_bytes=64 * 1024)
    errors: list[Exception] = []

    def _writer() -> None:
        try:
            for i in range(120):
                exp.export_span(
                    session_id="s1",
                    run_id=f"r{i}",
                    step=i,
                    kind="tool",
                    name="read_file",
                    status="ok",
                    latency_ms=3,
                    metadata={"pad": "y" * 700},
                )
        except Exception as exc:
            errors.append(exc)

    def _reader() -> None:
        try:
            for _ in range(60):
                spans = exp.read_recent_spans(limit=10)
                assert isinstance(spans, list)
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_writer)
    t2 = threading.Thread(target=_reader)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert errors == []
    assert len(exp.read_recent_spans(limit=5)) == 5

    # Simulated PermissionError on disk write must be swallowed gracefully
    orig_open = Path.open

    def _fail_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == jsonl:
            raise PermissionError("simulated Windows AV lock")
        return orig_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _fail_open)
    span = exp.export_span(
        session_id="s1", run_id="r_err", step=1, kind="llm", name="m", status="ok", latency_ms=1
    )
    assert span["name"] == "llm:m"


# ---------------------------------------------------------------------------
# R7: TPM entry reservation, bounded debt, spray-eviction defense & API quota
# ---------------------------------------------------------------------------
def test_r7_ratelimiter_tpm_reservation_debt_eviction_and_api_enforcement(tmp_path: Path) -> None:
    # 1. Tenant ID normalization
    assert normalize_tenant_id("  Tenant-A  ") == normalize_tenant_id("tenant-a")
    assert normalize_tenant_id("   ") == "default"

    # 2. Entry TPM reservation stops concurrent bursts BEFORE post-run accounting
    rl = TenantRateLimiter(rpm_limit=10, tpm_limit=2_000, max_tenants=16)
    ok1, _, _ = rl.check_and_consume_request("Tenant-A", estimated_tokens=1_000)
    ok2, _, _ = rl.check_and_consume_request(" tenant-a ", estimated_tokens=1_000)
    ok3, _, msg3 = rl.check_and_consume_request("tenant-a", estimated_tokens=1_000)
    assert ok1 is True and ok2 is True and ok3 is False and "TPM" in msg3

    # 3. Bounded overdraft debt persists after massive spike
    rl.record_token_usage("tenant-a", 4_500)
    snap_a = rl.snapshot()["tenants"]["tenant-a"]
    assert snap_a["tpm_remaining"] == 0
    assert snap_a["tpm_debt"] > 0

    # 4. Spraying 40 distinct tenant IDs must NOT evict throttled "tenant-a"
    for i in range(40):
        rl.check_and_consume_request(f"spray-{i}", estimated_tokens=100)
    assert "tenant-a" in rl.snapshot()["tenants"]
    assert len(rl.snapshot()["tenants"]) <= 16

    # 5. API: failed start_run (missing provider -> 400) does NOT consume RPM,
    #    and /api/eval/runs enforces RPM -> 429!
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "forge.db"),
        forge_default_workspace=str(tmp_path),
        forge_tenant_rpm_limit=1,
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        sid = client.post("/api/sessions", json={"workspace": str(tmp_path)}).json()["session"]["id"]
        # Fails with 400 because no provider configured — RPM must remain untouched (1.0)
        r_bad = client.post(
            f"/api/sessions/{sid}/runs",
            json={"prompt": "hi"},
            headers={"X-Tenant-Id": "quota-check"},
        )
        assert r_bad.status_code == 400
        quotas = client.get("/api/governance/quotas").json()
        assert "quota-check" not in quotas["tenants"]

        # Configure a dummy provider & exhaust 1 RPM via /api/eval/runs (or direct check)
        client.post(
            "/api/providers",
            json={
                "name": "Dummy",
                "baseUrl": "https://dummy.example",
                "apiKey": "sk-dummy",
                "models": ["m1"],
                "defaultModel": "m1",
            },
        )
        # Pre-exhaust RPM for tenant "eval-t" via invalid-strategy? No: valid check first!
        r_eval1 = client.post(
            "/api/eval/runs",
            json={"strategies": ["baseline_react"], "task_ids": ["nonexistent_fast_stop"]},
            headers={"X-Tenant-Id": "eval-t"},
        )
        assert r_eval1.status_code == 200
        # Cancel immediately so background eval doesn't linger
        client.post(f"/api/eval/runs/{r_eval1.json()['eval_id']}/cancel")
        # Second eval run for same tenant within same minute must be rate-limited (429)!
        r_eval2 = client.post(
            "/api/eval/runs",
            json={"strategies": ["baseline_react"], "task_ids": ["nonexistent_fast_stop"]},
            headers={"X-Tenant-Id": "eval-t"},
        )
        assert r_eval2.status_code == 429


# ---------------------------------------------------------------------------
# R8: Cancelled approval writes no permanent allow rule; CSRF scheme/Host;
#     failed MCP disconnect succeeds
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_r8_approval_race_csrf_hardening_and_failed_mcp_disconnect(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "forge.db"),
        forge_default_workspace=str(tmp_path),
    )
    app = create_app(cfg)

    # 1. Approval cancelled before POST /api/approvals/{id} must NOT write a permanent allow rule
    req, fut = app.state.approvals.create_request(
        session_id="s_apr",
        run_id="r_apr",
        step=1,
        tool_name="run_bash",
        arguments={"command": "echo dangerous"},
        reason="needs approval",
    )
    fut.cancel()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as ac:
        r_apr = await ac.post(
            f"/api/approvals/{req.id}",
            json={"approved": True, "remember_rule": True},
        )
        assert r_apr.status_code in {404, 409}
        perms = (await ac.get("/api/permissions")).json()
        assert perms["allow"] == []

        # 2. CSRF blocks non-http schemes (`custom://localhost`) & mismatched ports
        r_scheme = await ac.post(
            "/api/sessions",
            json={"workspace": str(tmp_path)},
            headers={"Origin": "custom://localhost"},
        )
        assert r_scheme.status_code == 403
        r_port = await ac.post(
            "/api/sessions",
            json={"workspace": str(tmp_path)},
            headers={"Origin": "http://localhost:9999"},
        )
        assert r_port.status_code == 403
        # Valid Tauri origin still allowed
        r_tauri = await ac.post(
            "/api/sessions",
            json={"workspace": str(tmp_path)},
            headers={"Origin": "tauri://localhost"},
        )
        assert r_tauri.status_code == 200

    # 3. Failed MCP server can be disconnected/deleted cleanly
    mgr = MCPManager()
    mgr._failed["broken-srv"] = "ConnectionError: offline"
    mcp_file = tmp_path / "mcp_servers.json"
    mcp_file.write_text(
        json.dumps({"mcpServers": {"broken-srv": {"transport": "http", "url": "https://down.example"}}}),
        encoding="utf-8",
    )
    assert await mgr.disconnect_server("broken-srv") is True
    assert "broken-srv" not in mgr._failed
    mgr.save_configs_to_file(mcp_file)
    saved = json.loads(mcp_file.read_text(encoding="utf-8"))
    assert "broken-srv" not in saved["mcpServers"]
