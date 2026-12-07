"""v0.9.0 Offline Workbench Tests: Plan-Only Mode, Manual Compaction, Workspace Diff (Git & Checkpoints), and Code Search."""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.context import ContextManager
from forge_agent.core.hooks import HookAction, SecurityPolicyHook


def test_plan_mode_physically_blocks_mutations_and_injects_plan_prompt(tmp_path: Path) -> None:
    """Plan Mode denies all file edits and mutating shell commands while allowing read-only inspection."""
    hook = SecurityPolicyHook(require_approval_for_edits=False, plan_only=True)
    assert hook.evaluate("read_file", {"path": "app.py"}).action == HookAction.ALLOW
    assert hook.evaluate("grep_search", {"pattern": "def"}).action == HookAction.ALLOW
    assert hook.evaluate("run_bash", {"command": "pytest -q"}).action == HookAction.ALLOW
    assert hook.evaluate("edit_file", {"path": "app.py"}).action == HookAction.DENY
    assert hook.evaluate("write_file", {"path": "app.py"}).action == HookAction.DENY
    assert hook.evaluate("multi_edit", {"path": "app.py"}).action == HookAction.DENY
    assert hook.evaluate("run_bash", {"command": "python fix.py"}).action == HookAction.DENY

    cm = ContextManager(plan_only=True)
    msgs = cm.to_openai_messages([{"role": "user", "content": "plan fix", "is_compacted": False}], tmp_path, "local")
    assert "[Execution Mode: PLAN ONLY (Read-Only)]" in msgs[1]["content"]


@pytest.mark.asyncio
async def test_api_plan_mode_e2e_preserves_files_and_manual_compact(tmp_path: Path) -> None:
    """Running mock agent with plan_only=True denies edits cleanly and preserves original code; manual compact works."""
    ws = tmp_path / "plan_ws"
    ws.mkdir()
    calc = ws / "calculator.py"
    original = (
        "def add(a: float, b: float) -> float:\n    return a + b\n\n\n"
        "def safe_divide(a: float, b: float) -> float:\n    return a / b\n\n\n"
        "def apply_discount(price: float, discount_rate: float) -> float:\n"
        "    if discount_rate < 0 or discount_rate > 1:\n"
        '        raise ValueError("discount_rate must be between 0 and 1")\n'
        "    return round(price * discount_rate, 2)\n"
    )
    calc.write_text(original, encoding="utf-8")
    (ws / "test_calculator.py").write_text(
        "from calculator import apply_discount\ndef test_d(): assert apply_discount(100, 0.2) == 80.0\n",
        encoding="utf-8",
    )

    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "plan.db"))
    app = create_app(cfg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        sid = (
            await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "provider": "mock", "model": "mock-forge-v1"},
            )
        ).json()["session"]["id"]

        r_run = await client.post(
            f"/api/sessions/{sid}/runs",
            json={"prompt": "排查计算器 bug", "require_approval_for_edits": False, "plan_only": True},
        )
        run_id = r_run.json()["run_id"]
        async with client.stream("GET", f"/api/runs/{run_id}/events") as stream:
            async for _ in stream.aiter_lines():
                pass

        # File must remain 100% untouched because Plan Mode denied edit_file!
        assert calc.read_text(encoding="utf-8") == original

        # Manual compaction endpoint (/compact) should condense earlier turns cleanly
        r_cmp = await client.post(f"/api/sessions/{sid}/compact")
        assert r_cmp.status_code == 200
        assert r_cmp.json()["compacted"] is True
        assert r_cmp.json()["compacted_messages"] >= 1


@pytest.mark.asyncio
async def test_api_workspace_search_and_diff_checkpoints_and_git(tmp_path: Path) -> None:
    """GET /api/workspace/search filters secrets; GET /api/workspace/diff supports both checkpoint fallback and Git repos."""
    ws = tmp_path / "nogit"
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
    (ws / ".env").write_text("apply_discount_SECRET=topsecret\n", encoding="utf-8")

    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "diff.db"))
    app = create_app(cfg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # 1. Full-text search finds calculator.py but NEVER leaks .env
        r_search = await client.get("/api/workspace/search", params={"workspace": str(ws), "q": "apply_discount"})
        assert r_search.status_code == 200
        hit_paths = {m["path"] for m in r_search.json()["matches"]}
        assert "calculator.py" in hit_paths
        assert ".env" not in hit_paths

        # 2. Non-Git workspace diff falls back to live checkpoint unified diffs!
        sid = (
            await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "provider": "mock", "model": "mock-forge-v1"},
            )
        ).json()["session"]["id"]
        r_run = await client.post(
            f"/api/sessions/{sid}/runs",
            json={"prompt": "修复 bug", "require_approval_for_edits": False},
        )
        async with client.stream("GET", f"/api/runs/{r_run.json()['run_id']}/events") as stream:
            async for _ in stream.aiter_lines():
                pass

        r_diff = await client.get("/api/workspace/diff", params={"workspace": str(ws), "session_id": sid})
        assert r_diff.status_code == 200
        d = r_diff.json()
        assert d["source"] == "checkpoints"
        assert len(d["files"]) == 1
        assert d["files"][0]["path"] == "calculator.py"
        assert "+    return round(price * (1 - discount_rate), 2)" in d["files"][0]["diff"]

        # 3. Real Git repo diff detection
        git_ws = tmp_path / "git_repo"
        git_ws.mkdir()
        subprocess.run(["git", "init"], cwd=git_ws, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@forge.local"], cwd=git_ws, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Forge"], cwd=git_ws, check=True, capture_output=True)
        (git_ws / "hello.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "hello.py"], cwd=git_ws, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=git_ws, check=True, capture_output=True)
        (git_ws / "hello.py").write_text("x = 42\n", encoding="utf-8")

        r_gdiff = await client.get("/api/workspace/diff", params={"workspace": str(git_ws)})
        assert r_gdiff.status_code == 200
        gd = r_gdiff.json()
        assert gd["source"] == "git"
        assert gd["files"][0]["path"] == "hello.py"
        assert "+x = 42" in gd["files"][0]["diff"]
