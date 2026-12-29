"""v0.60 Real Cloud API E2E Tests: Global Observability & Runner Regression Compare (`pytest -m live`).

100% real cloud LLM calls against the Aliyun Qianwen OpenAI-compatible gateway
(`deepseek-v4.1-flash-1214` in `.env`) — zero offline mock test suites:
1. FastAPI `GET /api/observability/overview` (global + workspace-scoped) aggregates real 2-turn
   harness runs with episodic recall, warm-cache calls and a real read-only code review.
2. `ReviewSelfHealPipeline` converging to `approve` + dual parallel Worktree workers batch-adopted
   in `app.state.store` drive self-heal convergence and handoff adoption metrics.
3. Isolated `create_runner_app(runs_dir=...)` `GET /api/test-runs/compare` auth, route precedence,
   exact per-case deltas, Windows/parametrized log parsing and a real cloud LLM round-trip.
4. Web UI observability modal + test-runner dashboard XSS/CDN safety with a stored `<script>`
   memory recalled by a real LLM turn.
"""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.delivery_pipeline import ReviewSelfHealPipeline
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.orchestrator import ParallelWorkerOrchestrator, ParallelWorkerTask
from forge_agent.core.worker_handoff import batch_adopt_worker_handoffs
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from scripts.test_runner_server import (
    _parse_pytest_case_outcomes,
    compare_run_records,
    create_runner_app,
)
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="v60 live auto-approved")


async def _run_live_harness(harness: Any, session_id: str, prompt: str, timeout: float = 180.0):
    return await asyncio.wait_for(
        harness.run(session_id, prompt, inline_approval_resolver=_auto_approve),
        timeout=timeout,
    )


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


def _init_git_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "v60@forge.local"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeV60"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)


def _run_pytest(repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=90,
    )


def _make_api_settings(live_cfg: LiveLLMConfig, db_path: Path):
    return make_live_settings(
        live_cfg,
        db_path,
        forge_tenant_rpm_limit=2000,
        forge_tenant_tpm_limit=20_000_000,
        forge_permission_mode="auto",
        forge_max_steps=16,
    )


def _assemble_memory_harness(live_cfg: LiveLLMConfig, cfg: Any, store: SessionStore, repo: Path, llm: Any, sid: str):
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(repo),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=False,
        permission_mode="auto",
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_personal_context=True,
        enable_episodic_memory=True,
        use_user_permissions=False,
        use_user_post_hooks=False,
        max_steps=14,
        session_id=sid,
    )[0]


@pytest.mark.asyncio
async def test_live_v60_01_observability_overview_aggregates_live_cache_review_memory(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """2-turn live runs + real review + pre-seeded memory aggregate correctly in global & ws views."""
    _guard_target(live_llm_config)
    repo = tmp_path / "obs_repo"
    _init_git_repo(
        repo,
        {
            "app.py": "def greet(name: str) -> str:\n    return f'hello {name}'\n",
            "README.md": "Zircon sample project for observability live verification.\n",
        },
    )
    (repo / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name.upper()}'\n",
        encoding="utf-8",
    )

    cfg = _make_api_settings(live_llm_config, tmp_path / "v60_01.db")
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_s = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_s.status_code == 200, r_s.text
        sid = r_s.json()["session"]["id"]

        store.upsert_episodic_memory(
            workspace=str(repo),
            title="zircon-verify release gate command",
            category="build_cmd",
            problem_pattern="zircon-verify release check command required",
            root_cause="Release verification uses a specific gate",
            solution="Run python -m pytest -q for the zircon-verify release gate",
            tags=["zircon-verify", "release"],
        )

        llm = _live_llm(live_llm_config)
        try:
            harness = _assemble_memory_harness(live_llm_config, cfg, store, repo, llm, sid)
            res1 = await _run_live_harness(
                harness,
                sid,
                "zircon-verify release check: use read_file on app.py and tell me in one short sentence "
                "what the function in app.py returns.",
            )
            assert res1.status == "completed", res1
            res2 = await _run_live_harness(
                harness,
                sid,
                "Summarize your previous answer in five words. Do not edit files or run commands.",
            )
            assert res2.status == "completed", res2
        finally:
            await llm.aclose()

        r_rev = await asyncio.wait_for(
            client.post(
                f"/api/sessions/{sid}/review",
                json={"focus_paths": ["app.py"], "instructions": "Review the greeting behavior change."},
            ),
            timeout=180.0,
        )
        assert r_rev.status_code == 200, r_rev.text

        for params in ({"days": 7}, {"days": 7, "workspace": str(repo)}):
            r_ov = await client.get("/api/observability/overview", params=params)
            assert r_ov.status_code == 200, r_ov.text
            ov = r_ov.json()
            for top_key in ("window_days", "sessions", "cache", "compaction", "reviews", "handoffs", "episodic_memory", "cost"):
                assert top_key in ov, f"Missing key {top_key}"
            c = ov["cache"]
            assert c["total_calls"] >= 2
            assert c["total_prompt_tokens"] > 0
            assert any(bm["model"] == live_llm_config.model for bm in c["by_model"]), c["by_model"]
            assert ov["reviews"]["total_reviews"] >= 1, ov["reviews"]
            assert ov["episodic_memory"]["total_items"] >= 1, ov["episodic_memory"]
            assert ov["episodic_memory"]["total_hits"] >= 1, ov["episodic_memory"]
            assert len(ov["episodic_memory"]["top_memories"]) >= 1
            today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            assert any(d["date"] == today_utc for d in ov["cost"]["daily_series"]), ov["cost"]
            assert ov["cost"]["total_cost_usd"] >= 0.0

        # Workspace filtering actually excludes other workspaces' sessions.
        other_ws = tmp_path / "other_empty_ws"
        other_ws.mkdir()
        r_other = await client.get(
            "/api/observability/overview", params={"days": 7, "workspace": str(other_ws)}
        )
        assert r_other.status_code == 200
        other_ov = r_other.json()
        assert other_ov["cache"]["total_calls"] == 0
        assert other_ov["sessions"]["total"] == 0

    # Empty database must return exact zeros with zero division anywhere.
    empty_store = SessionStore(tmp_path / "empty_db.sqlite")
    empty_ov = empty_store.get_observability_overview(days=30)
    assert empty_ov["cache"]["overall_cache_hit_rate"] == 0.0
    assert empty_ov["cache"]["warm_cache_hit_rate"] == 0.0
    assert empty_ov["cache"]["total_calls"] == 0
    assert empty_ov["compaction"]["avg_reduction_ratio"] == 0.0
    assert empty_ov["reviews"]["blocking_rate"] == 0.0
    assert empty_ov["reviews"]["self_heal_convergence_rate"] == 0.0
    assert empty_ov["cost"]["total_cost_usd"] == 0.0
    assert empty_ov["cost"]["daily_series"] == []


@pytest.mark.asyncio
async def test_live_v60_02_observability_self_heal_and_handoff_metrics_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Self-heal convergence + dual Worktree batch adoption persisted into FastAPI store."""
    _guard_target(live_llm_config)
    heal_repo = tmp_path / "heal_repo"
    _init_git_repo(
        heal_repo,
        {
            "rate.py": "def unit_rate(total: float, units: int) -> float:\n    raise NotImplementedError\n",
            "test_rate.py": (
                "import pytest\n"
                "from rate import unit_rate\n\n"
                "def test_unit_rate():\n"
                "    assert unit_rate(100.0, 4) == 25.0\n"
                "    with pytest.raises(ValueError):\n"
                "        unit_rate(100.0, 0)\n"
                "    with pytest.raises(ValueError):\n"
                "        unit_rate(-5.0, 2)\n"
            ),
        },
    )
    (heal_repo / "rate.py").write_text(
        "def unit_rate(total: float, units: int) -> float:\n"
        "    # BUG: divides by zero on units <= 0 and accepts negative total\n"
        "    return total / units\n",
        encoding="utf-8",
    )

    batch_repo = tmp_path / "batch_repo"
    _init_git_repo(
        batch_repo,
        {
            "alpha.py": "def alpha_val() -> int:\n    return 0  # BUG: should return 11\n",
            "beta.py": "def beta_val() -> int:\n    return 0  # BUG: should return 22\n",
            "test_ab.py": (
                "from alpha import alpha_val\n"
                "from beta import beta_val\n\n"
                "def test_ab():\n"
                "    assert alpha_val() == 11\n"
                "    assert beta_val() == 22\n"
            ),
        },
    )

    cfg = _make_api_settings(live_llm_config, tmp_path / "v60_02.db")
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        sid1 = (
            await client.post(
                "/api/sessions",
                json={"workspace": str(heal_repo), "provider": "openai", "model": live_llm_config.model},
            )
        ).json()["session"]["id"]
        sid2 = (
            await client.post(
                "/api/sessions",
                json={"workspace": str(batch_repo), "provider": "openai", "model": live_llm_config.model},
            )
        ).json()["session"]["id"]

        llm = _live_llm(live_llm_config)
        try:
            pipeline = ReviewSelfHealPipeline(
                llm=llm,
                sandbox=LocalSandbox(heal_repo),
                store=store,
                review_max_steps=6,
                worker_max_steps=10,
            )
            pipe_rep = await asyncio.wait_for(
                pipeline.run(
                    workspace_root=heal_repo,
                    instructions=(
                        "unit_rate(total, units) must validate units > 0 and total >= 0 (raising ValueError "
                        "otherwise) and return total / units, passing test_rate.py."
                    ),
                    focus_paths=["rate.py", "test_rate.py"],
                    max_fix_rounds=2,
                    verify_cmd=f'"{sys.executable}" -m pytest -q',
                    session_id=sid1,
                ),
                timeout=300.0,
            )
            assert pipe_rep.converged is True, pipe_rep.to_dict()
            assert pipe_rep.final_verdict == "approve", pipe_rep.to_dict()
            assert _run_pytest(heal_repo).returncode == 0

            orch = ParallelWorkerOrchestrator(
                llm=llm,
                sandbox=LocalSandbox(batch_repo),
                store=store,
                max_concurrency=2,
                max_steps=12,
            )
            orch_rep = await asyncio.wait_for(
                orch.run_batch(
                    tasks=[
                        ParallelWorkerTask(
                            id="fix_alpha_v60",
                            task=(
                                "Edit ONLY alpha.py so alpha_val() returns 11. Do not run shell/pytest commands "
                                "or touch other files; stop immediately and report after editing alpha.py."
                            ),
                            focus_paths=["alpha.py"],
                        ),
                        ParallelWorkerTask(
                            id="fix_beta_v60",
                            task=(
                                "Edit ONLY beta.py so beta_val() returns 22. Do not run shell/pytest commands "
                                "or touch other files; stop immediately and report after editing beta.py."
                            ),
                            focus_paths=["beta.py"],
                        ),
                    ],
                    session_id=sid2,
                    run_id="run_v60_02",
                    auto_review=False,
                ),
                timeout=300.0,
            )
            assert orch_rep.all_succeeded, orch_rep.to_dict()
            hids = [o.handoff_id for o in orch_rep.outcomes if o.handoff_id]
            assert len(hids) == 2, orch_rep.to_dict()

            batch_res = await asyncio.wait_for(
                batch_adopt_worker_handoffs(
                    store=store,
                    main_workspace=batch_repo,
                    handoff_ids=hids,
                    sandbox=LocalSandbox(batch_repo),
                    run_verification=False,
                    expected_session_id=sid2,
                ),
                timeout=120.0,
            )
            assert set(batch_res["adopted_paths"]) >= {"alpha.py", "beta.py"}, batch_res
            assert _run_pytest(batch_repo).returncode == 0
        finally:
            await llm.aclose()

        r_ov = await client.get("/api/observability/overview", params={"days": 30})
        assert r_ov.status_code == 200, r_ov.text
        ov = r_ov.json()
        assert ov["reviews"]["self_heal_runs"] >= 1, ov["reviews"]
        assert ov["reviews"]["self_heal_converged"] >= 1, ov["reviews"]
        assert ov["reviews"]["self_heal_convergence_rate"] > 0
        assert ov["handoffs"]["total"] >= 2, ov["handoffs"]
        assert ov["handoffs"]["adopted"] >= 2, ov["handoffs"]
        assert ov["reviews"]["total_reviews"] >= 2, ov["reviews"]


@pytest.mark.asyncio
async def test_live_v60_03_test_runner_compare_endpoint_live_diff(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Isolated test-runner compare route precedence, auth, exact deltas + real cloud LLM call."""
    _guard_target(live_llm_config)
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    def _write_run(run_id: str, duration: float, log_text: str, summary: str) -> None:
        meta = {
            "run_id": run_id,
            "suite": "live",
            "target": "tests/test_sample.py",
            "status": "failed",
            "started_at": "2026-12-29T00:00:00+00:00",
            "finished_at": "2026-12-29T00:00:12+00:00",
            "duration_s": duration,
            "git_commit": "abc1234" if run_id == "tr_base" else "def5678",
            "model": live_llm_config.model,
            "summary": summary,
            "counts": {"passed": 1 if run_id == "tr_base" else 2, "failed": 2, "skipped": 0, "deselected": 0, "errors": 0},
        }
        (runs_dir / f"{run_id}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (runs_dir / f"{run_id}.log").write_text(log_text, encoding="utf-8")

    _write_run(
        "tr_base",
        10.0,
        "tests/test_sample.py::test_a PASSED [ 33%]\n"
        "tests/test_sample.py::test_b FAILED [ 66%]\n"
        "tests/test_sample.py::test_c FAILED [100%]\n"
        "================= 2 failed, 1 passed in 10.00s ==================\n",
        "2 failed, 1 passed in 10.00s",
    )
    _write_run(
        "tr_head",
        12.5,
        "tests/test_sample.py::test_a FAILED [ 25%]\n"
        "tests/test_sample.py::test_b PASSED [ 50%]\n"
        "tests/test_sample.py::test_c FAILED [ 75%]\n"
        "tests/test_sample.py::test_d[param1] PASSED [100%]\n"
        "================= 2 failed, 2 passed in 12.50s ==================\n",
        "2 failed, 2 passed in 12.50s",
    )

    # Parser unit sanity on Windows separators, parametrization and summary re-print ordering.
    parsed = _parse_pytest_case_outcomes(
        "tests\\test_live_api_mega_suite.py::test_live_mega[01_foo] PASSED [ 10%]\n"
        "FAILED tests/test_live_api_mega_suite.py::test_live_mega[02_bar] - boom\n"
        "tests/test_x.py::test_ok XFAIL [ 30%]\n"
        "tests/test_x.py::test_ok XPASS [ 31%]\n"
        "tests/test_x.py::test_skip SKIPPED (reason) [ 32%]\n"
    )
    assert parsed == {
        "tests/test_live_api_mega_suite.py::test_live_mega[01_foo]": "passed",
        "tests/test_live_api_mega_suite.py::test_live_mega[02_bar]": "failed",
        "tests/test_x.py::test_skip": "skipped",
    }, parsed

    # Direct function comparison returns identical metrics.
    direct_cmp = compare_run_records("tr_base", "tr_head", runs_dir=runs_dir)
    assert direct_cmp["pass_rate_delta"] == 0.1667
    assert direct_cmp["duration_delta_s"] == 2.5

    app = create_runner_app(require_write_token="tok_v60", require_read_token=True, runs_dir=runs_dir)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://runner") as client:
        r_noauth = await client.get(
            "/api/test-runs/compare", params={"base": "tr_base", "head": "tr_head"}
        )
        assert r_noauth.status_code == 401, r_noauth.text

        auth = {"Authorization": "Bearer tok_v60"}
        r_cmp = await client.get(
            "/api/test-runs/compare", params={"base": "tr_base", "head": "tr_head"}, headers=auth
        )
        assert r_cmp.status_code == 200, r_cmp.text
        d = r_cmp.json()
        assert d["newly_failed"] == ["tests/test_sample.py::test_a"], d
        assert d["newly_fixed"] == ["tests/test_sample.py::test_b"], d
        assert d["still_failed"] == ["tests/test_sample.py::test_c"], d
        assert d["still_passed_count"] == 0
        assert d["added_cases"] == ["tests/test_sample.py::test_d[param1]"], d
        assert d["removed_cases"] == []
        assert d["pass_rate_delta"] == 0.1667
        assert d["duration_delta_s"] == 2.5
        assert "run" not in d, "Compare route must not be hijacked by /{run_id}"

        # Missing run ids -> 404; invalid format -> 404 (never misrouted silently).
        r_missing = await client.get(
            "/api/test-runs/compare", params={"base": "tr_base", "head": "tr_nope99"}, headers=auth
        )
        assert r_missing.status_code == 404, r_missing.text
        r_badid = await client.get(
            "/api/test-runs/compare", params={"base": "tr_base", "head": "bad id!"}, headers=auth
        )
        assert r_badid.status_code == 404, r_badid.text

        # Normal single-run route still works against the isolated runs_dir.
        r_one = await client.get("/api/test-runs/tr_base", headers=auth)
        assert r_one.status_code == 200 and r_one.json()["run"]["run_id"] == "tr_base"

    # Real cloud LLM round-trip through the Qianwen gateway.
    llm = _live_llm(live_llm_config)
    try:
        resp = await asyncio.wait_for(
            llm.complete(
                messages=[{"role": "user", "content": "Reply with the single word PONG and nothing else."}],
                tools=[],
                max_tokens=16,
            ),
            timeout=60.0,
        )
        assert "PONG" in (resp.content or "").upper(), resp.content
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v60_04_web_ui_observability_endpoint_and_xss_safety(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Stored XSS memory round-trips as JSON, is recalled by real LLM, and UI blocks are XSS/CDN safe."""
    _guard_target(live_llm_config)
    repo = tmp_path / "xss_repo"
    _init_git_repo(
        repo,
        {"README.md": "This repository uses the obsxss quarantine marker. The memo code word is COBALT-42.\n"},
    )

    cfg = _make_api_settings(live_llm_config, tmp_path / "v60_04.db")
    app = create_app(cfg)
    store: SessionStore = app.state.store
    xss_title = "<script>alert(1)</script> obsxss quarantine rule"

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_s = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_s.status_code == 200, r_s.text
        sid = r_s.json()["session"]["id"]

        store.upsert_episodic_memory(
            workspace=str(repo),
            title=xss_title,
            category="pitfall",
            problem_pattern="obsxss quarantine marker memo code word",
            solution="When asked about the obsxss quarantine memo, the code word is COBALT-42.",
            tags=["obsxss"],
        )

        llm = _live_llm(live_llm_config)
        try:
            harness = _assemble_memory_harness(live_llm_config, cfg, store, repo, llm, sid)
            res = await _run_live_harness(
                harness,
                sid,
                "obsxss quarantine check: read README.md and reply with the memo code word you find there.",
            )
            assert res.status == "completed", res
            assert "COBALT-42" in (res.final_answer or "").upper(), res.final_answer
        finally:
            await llm.aclose()

        r_html = await client.get("/")
        assert r_html.status_code == 200
        html = r_html.text
        assert "openObservabilityBtn" in html
        assert "observabilityModal" in html
        assert "/api/observability/overview" in html
        assert "/observability" in html

        start_idx = html.index('id="observabilityModal"')
        end_idx = html.index('id="cmdPaletteModal"', start_idx)
        modal_block = html[start_idx:end_idx]
        assert "onclick=" not in modal_block and "onchange=" not in modal_block
        assert 'data-action="open-observability"' in html
        assert 'data-action="set-obs-days"' in modal_block

        js_start = html.index("GLOBAL OBSERVABILITY MODAL")
        js_end = html.index("GLOBAL DELEGATED ACTION DISPATCHER", js_start)
        obs_js = html[js_start:js_end]
        assert "onclick=" not in obs_js and "onchange=" not in obs_js
        assert "innerHTML" not in obs_js
        assert "textContent" in obs_js

        assert not re.search(r"<script[^>]+src=[\"']http", html, re.IGNORECASE), "External script CDN forbidden"
        assert not re.search(r"<link[^>]+href=[\"']http", html, re.IGNORECASE), "External stylesheet CDN forbidden"

        r_ov = await client.get("/api/observability/overview", params={"days": 30})
        assert r_ov.status_code == 200, r_ov.text
        ov = r_ov.json()
        assert ov["episodic_memory"]["total_items"] >= 1
        assert ov["episodic_memory"]["total_hits"] >= 1
        titles = [m["title"] for m in ov["episodic_memory"]["top_memories"]]
        assert any("<script>alert(1)</script>" in t for t in titles), titles

    runner_app = create_runner_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=runner_app), base_url="http://runner") as rclient:
        r_dash = await rclient.get("/")
        assert r_dash.status_code == 200
        dash_html = r_dash.text
        assert "cmpBaseSelect" in dash_html and "cmpHeadSelect" in dash_html
        assert "/api/test-runs/compare" in dash_html
        assert "onclick=" not in dash_html and "onchange=" not in dash_html
        assert not re.search(r"<script[^>]+src=[\"']http", dash_html, re.IGNORECASE)
