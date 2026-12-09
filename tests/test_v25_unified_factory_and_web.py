"""ForgeAgent v0.25.0 tests: unified production/eval `assemble_harness` single source of truth
and Web Workbench HTML replay / slash command surface verification.
"""

from __future__ import annotations

from pathlib import Path

import httpx

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.llm import MockLLMClient
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.storage.store import SessionStore


def test_eval_runner_uses_unified_assemble_harness(tmp_path: Path) -> None:
    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "unified.db"))
    runner = EvalRunner(cfg)
    store = SessionStore(tmp_path / "unified.db")

    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")

    h_base = runner._build_strategy_harness(EVAL_STRATEGIES["baseline_react"], MockLLMClient(), ws, "local", store)
    h_full = runner._build_strategy_harness(EVAL_STRATEGIES["full_harness"], MockLLMClient(), ws, "local", store)

    # Both strategies inherit full production built-in tools (including v0.20-v0.24 additions)
    for h in (h_base, h_full):
        names = set(h.tools.list_names())
        assert {"read_file", "edit_file", "multi_edit", "apply_patch", "lsp_diagnostics", "code_symbols"} <= names
        # Eval isolation keeps user hooks/permissions disabled and omits todo_write
        assert "todo_write" not in names
        assert h.post_hooks.hook_store is None

    # Strategy-specific flags remain strictly honored via unified factory
    assert "load_skill" not in h_base.tools.list_names()
    assert "delegate_explore" not in h_base.tools.list_names()
    assert "load_skill" in h_full.tools.list_names()
    assert "delegate_explore" in h_full.tools.list_names()
    assert h_base.doom_loop_threshold == 6
    assert h_full.doom_loop_threshold == 3


async def test_web_workbench_v25_html_surface(tmp_path: Path) -> None:
    app = create_app(Settings(forge_provider="mock", forge_db_path=str(tmp_path / "web.db")))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_idx = await client.get("/")
        assert r_idx.status_code == 200
        html = r_idx.text
        assert "agentModeSelect" in html
        assert "exportSessionHtmlById" in html
        assert "/problems" in html
        assert "/recipes" in html
        assert "/replay" in html
        assert "revertDiffHunk" in html

        r_eval = await client.get("/eval")
        assert r_eval.status_code == 200


def test_version_is_0_25_0() -> None:
    import forge_agent

    assert forge_agent.__version__ == "0.25.0"
