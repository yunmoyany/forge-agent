"""ForgeAgent v0.25.0+ tests: unified production/eval `assemble_harness` single source of truth
and Web Workbench HTML replay / slash command surface verification (zero offline mock option).
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import httpx

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.llm import LLMClient, LLMResponse
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.storage.store import SessionStore


class _UnusedLLM(LLMClient):
    model = "deepseek-chat"

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: Any = None,
    ) -> LLMResponse:
        raise AssertionError("_UnusedLLM must not be called")


def test_eval_runner_uses_unified_assemble_harness(tmp_path: Path) -> None:
    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "unified.db"))
    runner = EvalRunner(cfg)
    store = SessionStore(tmp_path / "unified.db")

    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")

    unused = _UnusedLLM()
    h_base = runner._build_strategy_harness(EVAL_STRATEGIES["baseline_react"], unused, ws, "local", store)
    h_full = runner._build_strategy_harness(EVAL_STRATEGIES["full_harness"], unused, ws, "local", store)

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


async def test_web_workbench_html_surface_and_no_offline_mock(tmp_path: Path) -> None:
    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "web.db")))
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
        assert "mock-forge-v1" not in html
        assert 'value="mock"' not in html

        r_eval = await client.get("/eval")
        assert r_eval.status_code == 200
        assert 'value="mock"' not in r_eval.text


def test_release_versions_match_project_metadata() -> None:
    import forge_agent

    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    expected = project["version"]
    assert forge_agent.__version__ == expected

    # PEP 440 beta releases have an equivalent SemVer prerelease identifier.
    import re
    expected = re.sub(r"b([0-9]+)$", r"-beta.\1", expected)
    desktop = root / "desktop"
    tauri = desktop / "src-tauri"
    cargo = tomllib.loads((tauri / "Cargo.toml").read_text(encoding="utf-8"))
    assert cargo["package"]["version"] == expected
    for manifest in (desktop / "package.json", tauri / "tauri.conf.json"):
        assert json.loads(manifest.read_text(encoding="utf-8"))["version"] == expected, manifest
