"""v0.7.0 Transactional Checkpoints, Graceful Cancellation, Circuit Breaker, and Docker Hardening Tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.checkpoints import rollback_checkpoint, rollback_run_checkpoints
from forge_agent.core.events import EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import DeltaCallback, LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.router import ModelRouterClient
from forge_agent.sandbox.docker_sandbox import DockerSandbox
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry


class _MultiEditLLM:
    """Performs 2 sequential edits to the same file + creates 1 brand-new file across turns."""

    model = "deepseek-chat"

    def __init__(self) -> None:
        self.step = 0

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        self.step += 1
        if self.step == 1:
            return LLMResponse(
                content="Edit 1 + create new file",
                tool_calls=[
                    ToolCall(
                        id="e1",
                        name="edit_file",
                        arguments={"path": "app.py", "old_text": "VAL = 1", "new_text": "VAL = 2"},
                    ),
                    ToolCall(
                        id="w1",
                        name="write_file",
                        arguments={"path": "generated.py", "content": "CREATED = True\n"},
                    ),
                ],
                prompt_tokens=800,
                completion_tokens=40,
                cached_tokens=0,
                model=self.model,
                finish_reason="tool_calls",
            )
        if self.step == 2:
            return LLMResponse(
                content="Edit 2 on app.py",
                tool_calls=[
                    ToolCall(
                        id="e2",
                        name="edit_file",
                        arguments={"path": "app.py", "old_text": "VAL = 2", "new_text": "VAL = 3"},
                    ),
                ],
                prompt_tokens=1200,
                completion_tokens=30,
                cached_tokens=900,
                model=self.model,
                finish_reason="tool_calls",
            )
        return LLMResponse(
            content="Done",
            prompt_tokens=1400,
            completion_tokens=20,
            cached_tokens=1100,
            model=self.model,
        )


@pytest.mark.asyncio
async def test_file_checkpoints_lifo_rollback_and_session_stats(tmp_path: Path) -> None:
    """Pre-edit snapshots allow exact LIFO rollback of multi-edit files and deletion of newly created files."""
    app_py = tmp_path / "app.py"
    app_py.write_text("VAL = 1\n", encoding="utf-8")

    store = SessionStore(tmp_path / "cp.db")
    sess = store.create_session(workspace=str(tmp_path))
    reg = build_default_registry()
    events: list[EventType] = []

    async def _on_ev(ev: Any) -> None:
        events.append(ev.type)

    harness = AgentHarness(
        llm=_MultiEditLLM(),
        tools=reg,
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, read_only_tools=reg.read_only_names())]),
    )
    res = await harness.run(sess["id"], "modify files", on_event=_on_ev)
    assert res.status == "completed"
    assert app_py.read_text(encoding="utf-8") == "VAL = 3\n"
    assert (tmp_path / "generated.py").exists()
    assert events.count(EventType.CHECKPOINT_CREATED) == 3

    # Verify session stats aggregate real KV-Cache hit rate, cost, and checkpoints count
    stats = store.get_session_stats(sess["id"])
    assert stats["cached_tokens"] == 2000
    assert stats["cache_hit_rate"] > 50.0
    assert stats["estimated_cost_usd"] > 0.0
    assert stats["checkpoints_count"] == 3

    # Roll back entire run in LIFO order: VAL 3 -> 2 -> 1 AND delete generated.py!
    rolled = rollback_run_checkpoints(store, tmp_path, sess["id"], res.run_id)
    assert len(rolled) == 3
    assert app_py.read_text(encoding="utf-8") == "VAL = 1\n"
    assert not (tmp_path / "generated.py").exists()

    # Double-rollback on an already rolled-back checkpoint must raise ValueError
    with pytest.raises(ValueError, match="already been rolled back"):
        rollback_checkpoint(store, tmp_path, rolled[0]["checkpoint_id"])


@pytest.mark.asyncio
async def test_api_checkpoint_rollback_and_graceful_run_cancel_sse(tmp_path: Path) -> None:
    """API exposes checkpoint rollback AND cancelling a HITL-paused run emits run_cancelled and closes SSE cleanly."""
    ws = tmp_path / "ws"
    ws.mkdir()
    calc = ws / "calculator.py"
    calc.write_text(
        "def add(a: float, b: float) -> float:\n    return a + b\n\n\n"
        "def safe_divide(a: float, b: float) -> float:\n    return a / b\n\n\n"
        "def apply_discount(price: float, discount_rate: float) -> float:\n"
        "    if discount_rate < 0 or discount_rate > 1:\n"
        '        raise ValueError("discount_rate must be between 0 and 1")\n'
        "    return round(price * discount_rate, 2)\n",
        encoding="utf-8",
    )
    (ws / "test_calculator.py").write_text(
        "from calculator import apply_discount\ndef test_d(): assert apply_discount(100, 0.2) == 80.0\n",
        encoding="utf-8",
    )

    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "api.db"))
    app = create_app(cfg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        s_resp = await client.post(
            "/api/sessions",
            json={"workspace": str(ws), "provider": "mock", "model": "mock-forge-v1"},
        )
        sid = s_resp.json()["session"]["id"]

        # Part 1: Run with auto-approve edits -> creates checkpoint -> rollback via REST API!
        r1 = await client.post(
            f"/api/sessions/{sid}/runs",
            json={"prompt": "修复 bug", "require_approval_for_edits": False},
        )
        run1_id = r1.json()["run_id"]
        async with client.stream("GET", f"/api/runs/{run1_id}/events") as stream:
            seen_events: list[str] = []
            async for line in stream.aiter_lines():
                if line.startswith("event: "):
                    seen_events.append(line.removeprefix("event: ").strip())
        assert "checkpoint_created" in seen_events
        assert "run_completed" in seen_events
        assert "price * (1 - discount_rate)" in calc.read_text(encoding="utf-8")

        cps = (await client.get(f"/api/sessions/{sid}/checkpoints")).json()["checkpoints"]
        assert len(cps) >= 1
        cp_id = cps[0]["id"]
        rb = await client.post(f"/api/sessions/{sid}/checkpoints/{cp_id}/rollback")
        assert rb.status_code == 200
        assert rb.json()["action"] == "restored"
        assert "price * discount_rate" in calc.read_text(encoding="utf-8")

        # Part 2: Start a run that pauses on HITL approval, cancel it mid-flight, verify SSE closes cleanly!
        s2 = (
            await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "provider": "mock", "model": "mock-forge-v1"},
            )
        ).json()["session"]["id"]
        r2 = await client.post(
            f"/api/sessions/{s2}/runs",
            json={"prompt": "修复 bug", "require_approval_for_edits": True},
        )
        run2_id = r2.json()["run_id"]

        async def _cancel_when_pending() -> None:
            for _ in range(100):
                det = (await client.get(f"/api/sessions/{s2}")).json()
                if det.get("pending_approvals"):
                    c_resp = await client.post(f"/api/runs/{run2_id}/cancel")
                    assert c_resp.status_code == 200
                    return
                await asyncio.sleep(0.05)
            raise AssertionError("Timed out waiting for HITL approval pause before cancel")

        cancel_task = asyncio.create_task(_cancel_when_pending())
        cancelled_events: list[str] = []
        async with client.stream("GET", f"/api/runs/{run2_id}/events") as stream:
            async for line in stream.aiter_lines():
                if line.startswith("event: "):
                    cancelled_events.append(line.removeprefix("event: ").strip())
        await cancel_task
        assert "approval_required" in cancelled_events
        assert "run_cancelled" in cancelled_events


class _FlakyClient:
    def __init__(self, model: str, fail_times: int) -> None:
        self.model = model
        self.fail_times = fail_times
        self.calls = 0

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise ConnectionError(f"{self.model} 503 unavailable")
        return LLMResponse(content=f"ok from {self.model}", model=self.model, prompt_tokens=10, completion_tokens=5)


@pytest.mark.asyncio
async def test_router_circuit_breaker_skips_unhealthy_primary_and_recovers() -> None:
    """Circuit breaker trips after threshold, skips primary in O(1), and probes again after cooldown."""
    primary = _FlakyClient("primary-llm", fail_times=2)
    fallback = _FlakyClient("fallback-llm", fail_times=0)
    router = ModelRouterClient(
        primary=primary,
        fallbacks=[fallback],
        max_retries_per_provider=0,
        base_backoff_sec=0.0,
        circuit_failure_threshold=2,
        circuit_cooldown_sec=0.12,
    )

    # Call 1 & 2: primary fails -> falls back to fallback -> trips circuit on failure #2
    r1 = await router.complete([], [])
    r2 = await router.complete([], [])
    assert r1.model == "fallback-llm"
    assert r2.model == "fallback-llm"
    assert primary.calls == 2
    assert router.stats.circuit_trips == 1

    # Call 3 (within cooldown): primary MUST be skipped without calling it!
    r3 = await router.complete([], [])
    assert r3.model == "fallback-llm"
    assert primary.calls == 2
    assert router.stats.circuit_skipped == 1

    # Wait for cooldown -> half-open probe succeeds and restores primary!
    await asyncio.sleep(0.15)
    r4 = await router.complete([], [])
    assert r4.model == "primary-llm"
    assert primary.calls == 3


def test_docker_sandbox_least_privilege_hardening_flags(tmp_path: Path) -> None:
    sb = DockerSandbox(tmp_path, image="python:3.12-slim")
    args = sb.build_docker_args("python -m pytest -q")
    assert "--network=none" in args
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges" in args
    assert "PYTHONDONTWRITEBYTECODE=1" in args
