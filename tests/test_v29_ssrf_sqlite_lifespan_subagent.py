"""ForgeAgent v0.29.0 tests:
- Pre-hop SSRF redirect validation (blocks 302 -> 127.0.0.1 / metadata BEFORE sending internal request)
- Streaming download byte cap (2 MB hard limit in web_fetch)
- SQLite concurrency pragmas (WAL + busy_timeout + composite indexes)
- FastAPI lifespan graceful shutdown (cancels active runs & kills orphan background processes)
- Subagent malformed-JSON tool-call self-correction guard
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.subagent import ExplorerSubagent
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.web_fetch import fetch_url_safely


@pytest.mark.asyncio
async def test_web_fetch_blocks_ssrf_redirect_before_hitting_internal_host() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.host == "93.184.216.34":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/iam/"},
            )
        return httpx.Response(200, text="INTERNAL SECRET THAT MUST NEVER BE REACHED")

    with pytest.raises(ValueError, match="Redirect blocked before request"):
        await fetch_url_safely(
            "http://93.184.216.34/start",
            resolve_dns=False,
            transport=httpx.MockTransport(handler),
        )

    # CRITICAL: The internal metadata host was NEVER requested over the wire!
    assert requested_urls == ["http://93.184.216.34/start"]


@pytest.mark.asyncio
async def test_web_fetch_enforces_streaming_byte_cap_and_relative_public_redirect() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/old":
            return httpx.Response(301, headers={"Location": "/new"})
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain; charset=utf-8"},
            content=b"A" * 5000,
        )

    final_url, ctype, text, byte_truncated = await fetch_url_safely(
        "http://93.184.216.34/old",
        max_bytes=1024,
        resolve_dns=False,
        transport=httpx.MockTransport(handler),
    )
    assert final_url == "http://93.184.216.34/new"
    assert "text/plain" in ctype
    assert byte_truncated is True
    assert len(text) == 1024


def test_sqlite_store_wal_busy_timeout_and_composite_indexes(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "perf.db")
    with store._connect() as conn:
        jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        bt = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        indexes = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
    assert str(jm).lower() == "wal"
    assert int(bt) >= 10000
    assert int(fk) == 1
    assert {"idx_traces_run", "idx_checkpoints_run", "idx_sessions_listing"} <= indexes


@pytest.mark.asyncio
async def test_fastapi_lifespan_shutdown_cleans_up_background_processes(tmp_path: Path) -> None:
    pm = get_process_manager()
    mp = await pm.start(
        command=f'"{sys.executable}" -c "import time; time.sleep(30)"',
        cwd=tmp_path,
        run_id="run_lifespan_test",
    )
    assert mp.running is True

    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "life.db")))
    async with app.router.lifespan_context(app):
        assert pm.get(mp.id) is not None

    # After lifespan exits, orphan background process must be terminated and removed!
    assert pm.get(mp.id) is None


@pytest.mark.asyncio
async def test_explorer_subagent_handles_malformed_tool_json_gracefully(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    class _BadArgsSubLLM:
        model = "sub-stub"

        def __init__(self) -> None:
            self.step = 0
            self.tool_feedback: list[str] = []

        async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta: Any = None) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    content="Inspecting",
                    tool_calls=[
                        ToolCall(
                            id="sub_tc_1",
                            name="read_file",
                            arguments={"_parse_error": "{broken"},
                            raw_arguments="{broken",
                        )
                    ],
                    prompt_tokens=40,
                    completion_tokens=15,
                    model=self.model,
                )
            self.tool_feedback = [m["content"] for m in messages if m.get("role") == "tool"]
            return LLMResponse(content="Done exploring.", tool_calls=[], prompt_tokens=60, completion_tokens=10, model=self.model)

    llm = _BadArgsSubLLM()
    explorer = ExplorerSubagent(llm=llm, sandbox=LocalSandbox(tmp_path), max_steps=3)
    res = await explorer.explore("Inspect app.py")
    assert res.report == "Done exploring."
    assert any("Malformed JSON arguments" in msg for msg in llm.tool_feedback)
