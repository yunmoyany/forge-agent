"""Tests for Phase 4: ModelRouter failover, TenantRateLimiter (HTTP 429), OTel exporter, and parallel read tools."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.llm import DeltaCallback, LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.ratelimit import TenantRateLimiter
from forge_agent.core.router import ModelRouterClient
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry

EXAMPLE_WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "buggy_calculator"


class _FailingLLM:
    def __init__(self, model: str = "primary-down") -> None:
        self.model = model
        self.calls = 0

    async def complete(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta: DeltaCallback | None = None
    ) -> LLMResponse:
        self.calls += 1
        raise TimeoutError("simulated upstream 504 timeout")


class _HealthyFallbackLLM:
    def __init__(self, model: str = "fallback-ok") -> None:
        self.model = model

    async def complete(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta: DeltaCallback | None = None
    ) -> LLMResponse:
        return LLMResponse(content="fallback succeeded", model=self.model, prompt_tokens=10, completion_tokens=5)


class _BatchReadLLM:
    """Emits two parallel read_file tool calls in turn 1, then finishes in turn 2."""

    model = "batch-test-llm"

    async def complete(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta: DeltaCallback | None = None
    ) -> LLMResponse:
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        if not tool_msgs:
            return LLMResponse(
                content="Reading both files in parallel.",
                tool_calls=[
                    ToolCall(id="call_a", name="read_file", arguments={"path": "calculator.py"}),
                    ToolCall(id="call_b", name="read_file", arguments={"path": "test_calculator.py"}),
                ],
                model=self.model,
                prompt_tokens=100,
                completion_tokens=20,
            )
        return LLMResponse(content="Both files inspected.", model=self.model, prompt_tokens=180, completion_tokens=15)


@pytest.mark.asyncio
async def test_model_router_retries_and_automatic_failover() -> None:
    primary = _FailingLLM()
    fallback = _HealthyFallbackLLM()
    router = ModelRouterClient(
        primary=primary,
        fallbacks=[fallback],
        max_retries_per_provider=1,
        base_backoff_sec=0.01,
    )
    resp = await router.complete(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert resp.content == "fallback succeeded"
    assert resp.model == "fallback-ok"
    assert primary.calls == 2  # initial + 1 retry
    assert router.stats.retries == 1
    assert router.stats.failovers == 1


def test_tenant_rate_limiter_rpm_and_tpm_enforcement() -> None:
    limiter = TenantRateLimiter(rpm_limit=2, tpm_limit=5000)
    ok1, _, _ = limiter.check_and_consume_request("tenant-a", estimated_tokens=500)
    ok2, _, _ = limiter.check_and_consume_request("tenant-a", estimated_tokens=500)
    ok3, retry3, msg3 = limiter.check_and_consume_request("tenant-a", estimated_tokens=500)
    assert ok1 is True and ok2 is True
    assert ok3 is False and retry3 > 0 and "RPM" in msg3

    # Independent tenant is unaffected
    ok_b, _, _ = limiter.check_and_consume_request("tenant-b", estimated_tokens=500)
    assert ok_b is True


@pytest.mark.asyncio
async def test_parallel_readonly_tools_and_otel_span_export(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)
    store = SessionStore(tmp_path / "s.db")
    otel = OTelSpanExporter(jsonl_path=tmp_path / "otel.jsonl")
    sess = store.create_session(workspace=str(ws), provider="openai", model="batch-test-llm")

    harness = AgentHarness(
        llm=_BatchReadLLM(),
        tools=build_default_registry(),
        sandbox=LocalSandbox(ws),
        store=store,
        telemetry_exporter=otel,
    )
    res = await harness.run(sess["id"], "Read both files")
    assert res.status == "completed"

    # Verify parallel batch metadata & deterministic tool result order
    msgs = [m for m in store.get_messages(sess["id"]) if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in msgs] == ["call_a", "call_b"]

    spans = otel.read_recent_spans(limit=20)
    assert any(s["name"] == "llm:batch-test-llm" for s in spans)
    tool_spans = [s for s in spans if s["attributes"].get("forge.span.kind") == "tool"]
    assert len(tool_spans) == 2
    assert all(s["attributes"].get("forge.meta.parallel_batch") == 2 for s in tool_spans)


@pytest.mark.asyncio
async def test_api_governance_429_and_telemetry_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws_api"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)

    cfg = Settings(
        _env_file=None,
        forge_provider="openai",
        openai_api_key="",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "gov.db"),
        forge_tenant_rpm_limit=1,
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_sess1 = await client.post(
            "/api/sessions",
            json={"workspace": str(ws), "provider": "openai", "model": "deepseek-chat", "sandbox_mode": "local"},
        )
        sid1 = r_sess1.json()["session"]["id"]
        r_sess2 = await client.post(
            "/api/sessions",
            json={"workspace": str(ws), "provider": "openai", "model": "deepseek-chat", "sandbox_mode": "local"},
        )
        sid2 = r_sess2.json()["session"]["id"]

        # Failed validation (missing API key -> 400) must NOT burn the tenant's RPM slot
        r_bad = await client.post(
            f"/api/sessions/{sid1}/runs",
            headers={"X-Tenant-Id": "acme"},
            json={"prompt": "修复 bug", "require_approval_for_edits": False},
        )
        assert r_bad.status_code == 400

        # Once a valid LLM client is available, the first run consumes the 1 RPM slot
        class _DummyLLM:
            model = "fake-model"
            base_url = "https://fake.test"
            raw_base_url = "https://fake.test"

            async def complete(self, *args, **kwargs):
                return LLMResponse(content="ok", model=self.model, prompt_tokens=10, completion_tokens=5)

            async def aclose(self) -> None:
                pass

        def _fake_role_clients(**kw):
            dummy = _DummyLLM()
            return {"main": dummy}, [dummy]

        monkeypatch.setattr(app.state.llm_config, "build_role_clients", _fake_role_clients)
        r1 = await client.post(
            f"/api/sessions/{sid1}/runs",
            headers={"X-Tenant-Id": "acme"},
            json={"prompt": "修复 bug", "require_approval_for_edits": False},
        )
        assert r1.status_code == 200

        # Immediate second request from same tenant hits 429 RPM quota
        r2 = await client.post(
            f"/api/sessions/{sid2}/runs",
            headers={"X-Tenant-Id": "acme"},
            json={"prompt": "再次运行"},
        )
        assert r2.status_code == 429
        assert "Retry-After" in r2.headers

        # Wait briefly for background run task to settle cleanly
        import asyncio

        run_id = r1.json()["run_id"]
        await client.post(f"/api/runs/{run_id}/cancel")
        await asyncio.sleep(0.05)

        # Check governance quotas & telemetry spans endpoints
        r_q = await client.get("/api/governance/quotas")
        assert r_q.status_code == 200
        assert "acme" in r_q.json()["tenants"]

        r_tel = await client.get("/api/telemetry/spans?limit=20")
        assert r_tel.status_code == 200
        assert "spans" in r_tel.json()
