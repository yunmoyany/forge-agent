"""End-to-end tests for FastAPI REST, SSE streaming, HITL approval, and session fork endpoints."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings

EXAMPLE_WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "buggy_calculator"


@pytest.mark.asyncio
async def test_api_sse_hitl_approval_and_fork_flow(tmp_path: Path) -> None:
    ws = tmp_path / "calc_api"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)

    cfg = Settings(
        forge_provider="mock",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "api.db"),
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health & Web Console HTML
        r_health = await client.get("/api/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        r_home = await client.get("/")
        assert r_home.status_code == 200
        assert "ForgeAgent" in r_home.text

        # 2. Create session
        r_sess = await client.post(
            "/api/sessions",
            json={"workspace": str(ws), "provider": "mock", "sandbox_mode": "local"},
        )
        assert r_sess.status_code == 200
        session_id = r_sess.json()["session"]["id"]

        # 3. Start run with HITL enabled
        r_run = await client.post(
            f"/api/sessions/{session_id}/runs",
            json={"prompt": "找出并修复 bug", "require_approval_for_edits": True},
        )
        assert r_run.status_code == 200
        run_id = r_run.json()["run_id"]

        # 4. Resolve HITL approval concurrently (ASGITransport buffers StreamingResponse until done)
        approved_ids: list[str] = []

        async def approve_when_pending() -> None:
            for _ in range(100):
                r_det = await client.get(f"/api/sessions/{session_id}")
                pending = r_det.json().get("pending_approvals", [])
                if pending:
                    apr_id = pending[0]["id"]
                    approved_ids.append(apr_id)
                    r_apr = await client.post(
                        f"/api/approvals/{apr_id}",
                        json={"approved": True, "comment": "Approved in test"},
                    )
                    assert r_apr.status_code == 200
                    return
                await asyncio.sleep(0.05)
            raise AssertionError("Timed out waiting for pending HITL approval")

        approver_task = asyncio.create_task(approve_when_pending())

        seen_events: list[str] = []
        async with client.stream("GET", f"/api/runs/{run_id}/events") as resp:
            assert resp.status_code == 200
            async for line in resp.aiter_lines():
                if line.startswith("event: "):
                    seen_events.append(line.removeprefix("event: ").strip())

        await approver_task

        assert "run_started" in seen_events
        assert "approval_required" in seen_events
        assert "approval_resolved" in seen_events
        assert "run_completed" in seen_events
        assert len(approved_ids) == 1

        # 5. Verify session detail, traces, and stats
        r_detail = await client.get(f"/api/sessions/{session_id}")
        assert r_detail.status_code == 200
        detail = r_detail.json()
        assert detail["stats"]["llm_calls"] == 5
        assert detail["stats"]["tool_calls"] == 4
        assert len(detail["traces"]) >= 9

        # 6. Fork session from seq=2
        r_fork = await client.post(
            f"/api/sessions/{session_id}/fork",
            json={"up_to_seq": 2, "title": "Branched Exploration"},
        )
        assert r_fork.status_code == 200
        forked_id = r_fork.json()["session"]["id"]

        r_fork_detail = await client.get(f"/api/sessions/{forked_id}")
        assert r_fork_detail.status_code == 200
        assert len(r_fork_detail.json()["messages"]) == 2
        assert r_fork_detail.json()["session"]["parent_session_id"] == session_id

        # 7. Rename & delete forked session
        r_patch = await client.patch(
            f"/api/sessions/{forked_id}", json={"title": "Renamed Branch"}
        )
        assert r_patch.status_code == 200
        assert r_patch.json()["session"]["title"] == "Renamed Branch"

        r_del = await client.delete(f"/api/sessions/{forked_id}")
        assert r_del.status_code == 200
        assert (await client.get(f"/api/sessions/{forked_id}")).status_code == 404


@pytest.mark.asyncio
async def test_api_runtime_llm_config_persistence_and_test(tmp_path: Path) -> None:
    cfg = Settings(
        forge_provider="mock",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "cfg.db"),
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_get = await client.get("/api/config/llm")
        assert r_get.status_code == 200
        data = r_get.json()
        assert len(data["presets"]) >= 6

        # Save a new runtime config with API key
        r_upd = await client.post(
            "/api/config/llm",
            json={
                "provider": "openai",
                "base_url": "https://api.deepseek.com/v1",
                "model": "deepseek-chat",
                "api_key": "sk-test-secret-key-9876",
                "temperature": 0.2,
            },
        )
        assert r_upd.status_code == 200
        updated = r_upd.json()
        assert updated["has_api_key"] is True
        assert updated["api_key_masked"] == "sk-t****9876"
        assert "sk-test-secret-key-9876" not in json.dumps(updated)

        # Test mock connectivity endpoint
        r_test = await client.post(
            "/api/config/llm/test",
            json={"provider": "mock", "model": "mock-forge-v1"},
        )
        assert r_test.status_code == 200
        assert r_test.json()["ok"] is True

    # Verify persistence across fresh app instance (including unified /api/config/settings)
    app2 = create_app(cfg)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app2), base_url="http://test"
    ) as client2:
        r_reloaded = await client2.get("/api/config/llm")
        reloaded = r_reloaded.json()
        assert reloaded["model"] == "deepseek-chat"
        assert reloaded["api_key_masked"] == "sk-t****9876"

        r_set = await client2.post(
            "/api/config/settings",
            json={
                "max_steps": 15,
                "tenant_rpm_limit": 50,
                "fallback_base_url": "https://api.openai.com/v1",
                "fallback_model": "gpt-4o-mini",
                "default_workspace": "examples/buggy_calculator",
            },
        )
        assert r_set.status_code == 200
        body = r_set.json()
        assert body["max_steps"] == 15
        assert body["tenant_rpm_limit"] == 50
        assert body["fallback_model"] == "gpt-4o-mini"
