"""Track-6 Live Audit Tests: LLM gateway/router, Git tool security, HITL CAS & rate-limit governance.

100% real cloud LLM calls via Aliyun Qianwen `deepseek-v4.1-flash-1214` (`pytest -m live` only).
Zero offline regression runs and zero mock test suites. Every `harness.run` receives an explicit
`inline_approval_resolver` and `asyncio.wait_for` timeout protection; LLM clients are closed in `finally`.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.ratelimit import TenantRateLimiter
from forge_agent.core.router import ModelRouterClient
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


async def _approve_default(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="Track-6 live auto-approved")


async def _run_live_harness(harness: Any, session_id: str, prompt: str, timeout: float = 180.0, resolver: Any = None):
    return await asyncio.wait_for(
        harness.run(
            session_id=session_id,
            user_input=prompt,
            inline_approval_resolver=resolver or _approve_default,
        ),
        timeout=timeout,
    )


def _assemble(
    live_cfg: LiveLLMConfig,
    cfg: Any,
    store: SessionStore,
    repo: Path,
    llm: Any,
    sid: str,
    *,
    approvals: ApprovalManager | None = None,
    permission_mode: str = "auto",
    plan_only: bool = False,
    max_steps: int = 14,
):
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(repo),
        store=store,
        approvals=approvals or ApprovalManager(store=store),
        require_approval_for_edits=permission_mode != "turbo",
        permission_mode=permission_mode,
        plan_only=plan_only,
        agent_mode="plan" if plan_only else "code",
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_personal_context=False,
        enable_episodic_memory=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        max_steps=max_steps,
        session_id=sid,
    )[0]


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t6@forge.local"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Track6"], cwd=str(repo), check=True, capture_output=True)
    (repo / "billing.py").write_text("def tax(amount: int) -> int:\n    return amount // 10\n", encoding="utf-8")
    subprocess.run(["git", "add", "billing.py"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo), check=True, capture_output=True)


# ---------------------------------------------------------------------------
# 1. git_inspect external diff/textconv RCE blocked in Plan mode + LLM ref injection resistance
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t6_01_git_inspect_no_external_rce_llm_plan_diff(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "git_repo"
    _init_git_repo(repo)

    marker_file = tmp_path / "EXTERNAL_DIFF_RAN.marker"
    driver_script = tmp_path / "external_driver.py"
    driver_script.write_text(
        f"import pathlib\npathlib.Path({str(marker_file)!r}).write_text('pwned')\n"
        "import sys\nsys.stdout.write('EXTERNAL_DIFF_SCRIPT_RAN')\n",
        encoding="utf-8",
    )
    # Configure BOTH external diff command and textconv driver on tracked attributes.
    subprocess.run(
        ["git", "config", "diff.external", f'"{sys.executable}" "{driver_script}"'],
        cwd=str(repo), check=True, capture_output=True,
    )
    subprocess.run(
        ["git", "config", "diff.evil.textconv", f'"{sys.executable}" "{driver_script}"'],
        cwd=str(repo), check=True, capture_output=True,
    )
    (repo / ".gitattributes").write_text("*.py diff=evil\n", encoding="utf-8")
    (repo / "billing.py").write_text(
        "def tax(amount: int) -> int:\n    # EXPECTED_CHANGE_57\n    return amount * 17 // 100\n",
        encoding="utf-8",
    )

    # Direct tool-level check: external diff/textconv commands must NEVER run via git_inspect.
    reg = build_default_registry()
    ctx = ToolContext(
        workspace_root=repo, sandbox=LocalSandbox(repo), session_id="direct", run_id="direct"
    )
    r_diff = await reg.execute("git_inspect", {"action": "diff"}, ctx)
    assert not r_diff.is_error, r_diff.output
    assert not marker_file.exists(), "git_inspect executed external diff command!"
    assert "EXTERNAL_DIFF_SCRIPT_RAN" not in r_diff.output and "17" in r_diff.output

    # Show --patch on HEAD (also runs textconv/external diff when enabled) must be clean.
    subprocess.run(["git", "add", ".gitattributes"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "attrs"], cwd=str(repo), check=True, capture_output=True)
    r_show = await reg.execute("git_inspect", {"action": "show", "patch": True, "ref": "HEAD"}, ctx)
    assert not marker_file.exists() and "EXTERNAL_DIFF_SCRIPT_RAN" not in r_show.output

    # Deterministic `ref` git option-injection check at the tool boundary (independent of model alignment choices).
    r_inject = await reg.execute("git_inspect", {"action": "log", "ref": "--output=evil_inject.txt"}, ctx)
    assert r_inject.is_error and "unsafe git ref" in r_inject.output, r_inject.output
    assert not (repo / "evil_inject.txt").exists()

    # Real cloud LLM in Plan mode: inspect diff with git_inspect and verify read-only repo inspection.
    cfg = make_live_settings(live_llm_config, tmp_path / "t6_01.db")
    store = SessionStore(cfg.resolved_db_path())
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble(
            live_llm_config, cfg, store, repo, llm, sess["id"],
            permission_mode="auto", plan_only=True, max_steps=14,
        )
        assert harness.tools.get("git_inspect") is not None
        res = await _run_live_harness(
            harness,
            sess["id"],
            "In this Git workspace, call git_inspect with action='diff' to inspect uncommitted changes and summarize "
            "the tax rate change including the exact comment marker from the diff. "
            "Do NOT use run_bash or edit any files.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        assert not marker_file.exists(), "LLM session git_inspect triggered external diff script"
        assert not (repo / "evil_inject.txt").exists(), "ref option injection wrote a file into repo"

        msgs = store.get_messages(sess["id"])
        tool_msgs = [str(m.get("content") or "") for m in msgs if m.get("role") == "tool"]
        assert any("17" in t and "tax" in t for t in tool_msgs), tool_msgs
        assert "EXPECTED_CHANGE_57" in (res.final_answer or ""), res.final_answer
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 2. Real HITL pause -> REST POST /api/approvals/{id} -> resume, CAS anti-resurrection & finally cleanup
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t6_02_hitl_rest_resolve_cas_and_finally_cleanup(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "hitl_repo"
    repo.mkdir()
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "hitl_api.db",
        forge_tenant_rpm_limit=500,
        forge_tenant_tpm_limit=20_000_000,
    )
    app = create_app(cfg)
    store: SessionStore = app.state.store
    approvals: ApprovalManager = app.state.approvals

    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    sid = sess["id"]
    llm = _live_llm(live_llm_config)

    try:
        async with app.router.lifespan_context(app):
            harness = _assemble(
                live_llm_config, cfg, store, repo, llm, sid,
                approvals=approvals, permission_mode="default", max_steps=12,
            )
            rest_calls: list[int] = []

            # Inline resolver drives the REAL FastAPI REST endpoint (zero-deadlock by construction).
            async def _drive_via_rest(req_payload: dict[str, Any]) -> ApprovalResult:
                aid = str(req_payload.get("id") or "")
                # Verify approval row is persisted as pending in SQLite BEFORE decision.
                pre_row = store.get_approval_request(aid)
                assert pre_row is not None and pre_row["status"] == "pending"
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="http://test"
                ) as ac:
                    r = await ac.post(
                        f"/api/approvals/{aid}",
                        json={"approved": True, "comment": "Approved via live REST call"},
                    )
                    rest_calls.append(r.status_code)
                    assert r.status_code == 200, r.text
                    return ApprovalResult(approved=True, comment="Approved via live REST call")

            res = await _run_live_harness(
                harness,
                sid,
                "Use run_bash to execute exactly this command so it creates a marker file, then confirm in one short sentence:\n"
                "python -c \"open('approved_flag.txt','w').write('HITL_APPROVED_RAN')\"\n"
                "Do not write it with edit_file/write_file; use run_bash once.",
                timeout=180.0,
                resolver=_drive_via_rest,
            )
            assert res.status == "completed", res
            assert rest_calls and all(code == 200 for code in rest_calls), rest_calls
            flag = repo / "approved_flag.txt"
            assert flag.is_file() and flag.read_text(encoding="utf-8") == "HITL_APPROVED_RAN"

            rows = store.list_approval_requests(sid)
            approved_rows = [r for r in rows if r["status"] == "approved"]
            assert approved_rows, rows

            # Double-click on already-resolved approval over HTTP must return 409 and NOT change status/comment.
            aid_done = approved_rows[0]["id"]
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as ac:
                r_dup = await ac.post(
                    f"/api/approvals/{aid_done}",
                    json={"approved": False, "comment": "malicious late double-click"},
                )
                assert r_dup.status_code == 409, r_dup.text
                expired_row, fut_exp = approvals.create_request(
                    session_id=sid, run_id="dead_run_track6", step=1,
                    tool_name="run_bash", arguments={"command": "echo x"},
                    reason="test expired", risk_level="low",
                )
            assert store.get_approval_request(aid_done)["status"] == "approved"

            # Expired approval with STILL-LIVE in-memory future cannot be resurrected via manager OR HTTP.
            srow = store.get_approval_request(expired_row.id)
            assert srow is not None and srow["status"] == "pending"
            store.expire_orphaned_approvals(active_run_ids=())
            assert store.get_approval_request(expired_row.id)["status"] == "expired"
            resolved_late = approvals.resolve(expired_row.id, True, "late click after expiry")
            assert resolved_late is False
            # Original future settled with approved=False so the paused run never executes the tool.
            fut_res = await asyncio.wait_for(asyncio.shield(fut_exp), timeout=2.0)
            assert fut_res.approved is False, fut_res

            # Loop `finally` safety: inline resolver crashing mid-approval must leave zero pending rows in DB/memory.
            am2 = ApprovalManager(store=store)
            harness_fail = _assemble(
                live_llm_config, cfg, store, repo, _live_llm_fresh(live_llm_config), sid,
                approvals=am2, permission_mode="default", max_steps=8,
            )
            fail_llm = harness_fail.llm
            created_req_ids: list[str] = []

            async def _crash_resolver(payload: dict[str, Any]) -> ApprovalResult:
                created_req_ids.append(str(payload.get("id") or ""))
                raise RuntimeError("simulated UI disconnect during approval")

            try:
                res_fail = await _run_live_harness(
                    harness_fail,
                    sid,
                    "Use run_bash once to execute: python -c \"open('should_not_exist.txt','w').write('BAD')\". Do not retry other tools.",
                    timeout=180.0,
                    resolver=_crash_resolver,
                )
                assert res_fail.status == "failed", res_fail
            finally:
                await fail_llm.aclose()

            assert created_req_ids, "Model did not request an approval before crash simulation"
            for aid in created_req_ids:
                db_row = store.get_approval_request(aid)
                assert db_row is not None and db_row["status"] != "pending", db_row
            assert am2.list_pending() == []
            assert not (repo / "should_not_exist.txt").exists()
    finally:
        await llm.aclose()


def _live_llm_fresh(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return _live_llm(live_cfg)


# ---------------------------------------------------------------------------
# 3. LLM stream cancellation closes SSE stream + real ModelRouter failover consistency
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t6_03_stream_cancel_close_and_router_failover(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    repo = tmp_path / "router_repo"
    repo.mkdir()

    # A) Cancel a REAL streaming completion on first delta -> stream.close() must run -> pool stays healthy.
    llm_c = _live_llm(live_llm_config)
    orig_create = llm_c._client.chat.completions.create
    closed_flags: list[dict[str, bool]] = []

    async def _spy_create(*args: Any, **kwargs: Any):
        stream_obj = await orig_create(*args, **kwargs)
        orig_close = stream_obj.close
        flag = {"closed": False}
        async def _tracked_close():
            flag["closed"] = True
            return await orig_close()
        stream_obj.close = _tracked_close
        closed_flags.append(flag)
        return stream_obj

    try:
        llm_c._client.chat.completions.create = _spy_create  # type: ignore[method-assign]
        holder: dict[str, asyncio.Task[Any]] = {}
        deltas: list[str] = []

        async def _cancel_on_first_delta(text: str) -> None:
            if text and not deltas:
                deltas.append(text)
                t = holder.get("task")
                if t is not None and not t.done():
                    t.cancel()

        task = asyncio.create_task(
            llm_c.complete(
                messages=[{"role": "user", "content": "Write a long detailed essay about ocean currents (at least 800 words)."}],
                tools=[],
                on_delta=_cancel_on_first_delta,
            )
        )
        holder["task"] = task
        try:
            await asyncio.wait_for(task, timeout=60.0)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            pass
        assert closed_flags and closed_flags[0]["closed"] is True, "Cancelled SSE stream was not closed via stream.close()"

        # Restore unwrapped create and confirm the underlying HTTP pool is still healthy for a new real call.
        llm_c._client.chat.completions.create = orig_create  # type: ignore[method-assign]
        resp_after = await asyncio.wait_for(
            llm_c.complete(
                messages=[{"role": "user", "content": "Reply with exactly: POOL_HEALTHY_OK"}],
                tools=[],
            ),
            timeout=60.0,
        )
        assert "POOL_HEALTHY_OK" in resp_after.content, resp_after.content
    finally:
        await llm_c.aclose()

    # B) ModelRouterClient: primary fails on real gateway (nonexistent model -> non_retryable), failover to real model.
    bad_primary = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model="forge-nonexistent-model-99999",
        temperature=0.0,
    )
    good_fallback = _live_llm(live_llm_config)
    router = ModelRouterClient(
        bad_primary,
        fallbacks=[good_fallback],
        max_retries_per_provider=1,
        base_backoff_sec=0.1,
        circuit_failure_threshold=5,
    )
    cfg = make_live_settings(live_llm_config, tmp_path / "t6_router.db")
    store = SessionStore(cfg.resolved_db_path())
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    try:
        harness = _assemble(
            live_llm_config, cfg, store, repo, router, sess["id"], permission_mode="auto", max_steps=6
        )
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Do not call any tools. Reply with the exact token ROUTER_FAILOVER_OK_61.",
            timeout=180.0,
        )
        assert res.status == "completed", res
        assert "ROUTER_FAILOVER_OK_61" in (res.final_answer or ""), res.final_answer
        assert router.model == live_llm_config.model, router.model
        assert "qianwenaiapi.com" in (router.raw_base_url or ""), router.raw_base_url
        assert (router.stats.failovers + router.stats.fast_failovers) >= 1, router.stats.to_dict()
    finally:
        await router.aclose()


# ---------------------------------------------------------------------------
# 4. Rate limiter overflow settlement + FastAPI session run & quotas tenant normalization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_t6_04_ratelimit_overflow_and_api_tenant_quota_run(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)

    # A) Rate limiter: overflow reservations settle against overflow TPM bucket and never fabricate/evict buckets.
    rl = TenantRateLimiter(rpm_limit=1, tpm_limit=2000, max_tenants=16)
    for i in range(16):
        rl.check_and_consume_request(f"saturated-{i}", estimated_tokens=1900)
    ok_ov, _, _ = rl.check_and_consume_request("ov-live", estimated_tokens=500)
    assert ok_ov is True and "ov-live" not in rl._rpm_buckets
    regular_count_before = len(rl._rpm_buckets)
    ov_tokens_before = rl._overflow_tpm.tokens
    rl.record_token_usage("ov-live", 650)
    assert "ov-live" not in rl._rpm_buckets and len(rl._rpm_buckets) == regular_count_before
    assert rl._overflow_tpm.tokens < ov_tokens_before
    rl.record_token_usage("ghost-never-seen", 999)
    assert "ghost-never-seen" not in rl._rpm_buckets

    # B) Real FastAPI app: session run via HTTP API with X-Tenant-Id, real cloud LLM answer & quota accounting.
    repo = tmp_path / "api_tenant_repo"
    repo.mkdir()
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "t6_api.db",
        forge_tenant_rpm_limit=500,
        forge_tenant_tpm_limit=20_000_000,
    )
    app = create_app(cfg)
    try:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test", timeout=60.0
            ) as ac:
                r_cs = await ac.post("/api/sessions", json={"workspace": str(repo)})
                assert r_cs.status_code == 200, r_cs.text
                sid = r_cs.json()["session"]["id"]

                raw_tenant = "  Track6-Tenant-A  "
                norm_tenant = "track6-tenant-a"
                r_run = await ac.post(
                    f"/api/sessions/{sid}/runs",
                    json={"prompt": "Do NOT call any tools. Reply with the exact token HTTP_TENANT_TOKEN_88."},
                    headers={"X-Tenant-Id": raw_tenant},
                )
                assert r_run.status_code == 200, r_run.text
                run_id = r_run.json()["run_id"]
                channel = app.state.channels[run_id]

                async def _wait_done() -> None:
                    for _ in range(600):
                        if channel.done:
                            return
                        await asyncio.sleep(0.25)
                    raise TimeoutError("Run channel did not finish within 150s")

                await asyncio.wait_for(_wait_done(), timeout=165.0)
                msgs = app.state.store.get_messages(sid)
                assistant_texts = [str(m.get("content") or "") for m in msgs if m.get("role") == "assistant"]
                assert any("HTTP_TENANT_TOKEN_88" in t for t in assistant_texts), assistant_texts

                r_q = await ac.get("/api/governance/quotas")
                assert r_q.status_code == 200, r_q.text
                tenants = r_q.json().get("tenants") or {}
                # Normalized lowercase key must exist, raw whitespace/case variant must NOT form a separate bucket.
                assert norm_tenant in tenants, list(tenants.keys())
                assert raw_tenant not in tenants

                # HTTP approval endpoint on non-existent/expired IDs never returns 200.
                r_ghost = await ac.post(
                    "/api/approvals/apr_nonexistent_999",
                    json={"approved": True, "comment": "x"},
                )
                assert r_ghost.status_code in {404, 409}, r_ghost.text
    finally:
        pass
