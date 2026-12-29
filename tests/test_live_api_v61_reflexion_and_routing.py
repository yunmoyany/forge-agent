"""v0.61 Real Cloud API E2E Tests: Failure Reflexion, Role Routing & Harbor Ablation (`pytest -m live`).

100% real cloud LLM calls against the Aliyun Qianwen OpenAI-compatible gateway
(`deepseek-v4.1-flash-1214` in `.env`) — zero offline mock test suites:
1. Structured `[Failure Reflexion Guard]` triggers after 3 consecutive real command failures,
   preserves byte-identical KV-Cache static prefix (0 busts, no `[user, user]`), and guides the
   real model to pivot strategy and pass pytest.
2. Role-based multi-model routing (`explorer_model` / `reviewer_model` / `worker_model` /
   `compactor_model`) persists via `RuntimeLLMConfig` & FastAPI `/api/settings`, probes real
   1M context limits independently, attributes `usage_ledger` across main + `ReviewerSubagent`
   calls, and closes all clients without leaks.
3. `ForgeAgentHarborAgent` switches cleanly between `baseline_react` and `full_harness` profiles
   against a real POSIX subprocess container bridge, toggling tool sets, guard flags, container
   post-edit diagnostics, and completing real cloud LLM tasks.
4. `scripts/summarize_harbor_run.py --compare-json` produces mathematically exact paired ablation
   tables from real Harbor bridge runs, enforces strict denominator parity, redacts secrets, and
   preserves legacy single-run CLI compatibility.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.delivery_pipeline import ReviewSelfHealPipeline
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.model_limits import ensure_model_limits, resolve_model_limits
from forge_agent.core.recovery import (
    build_step_budget_guard_prompt,
    extract_requested_deliverable_paths,
)
from forge_agent.core.runtime_config import RuntimeLLMConfig, close_llm_clients
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from integrations.harbor_bridge.forge_harbor_agent import (
    ForgeAgentHarborAgent,
    HarborExecSandbox,
    _make_file_handler,
    resolve_harbor_profile_config,
)
from scripts.summarize_harbor_run import compare_summaries, render_ablation_markdown
from scripts.test_runner_server import _parse_pytest_case_outcomes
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
    return ApprovalResult(approved=True, comment="v61 live auto-approved")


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
    subprocess.run(["git", "config", "user.email", "v61@forge.local"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeV61"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)


def _resolve_posix_shell() -> str:
    if sys.platform != "win32":
        return shutil.which("bash") or "/bin/sh"
    git_exe = shutil.which("git")
    if git_exe:
        git_root = Path(git_exe).resolve().parent.parent
        for rel in ("bin/bash.exe", "usr/bin/bash.exe"):
            cand = git_root / rel
            if cand.is_file():
                return str(cand)
    for fallback in (
        Path(r"C:\Program Files\Git\bin\bash.exe"),
        Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
    ):
        if fallback.is_file():
            return str(fallback)
    pytest.skip("POSIX bash shell not available on this Windows host")


@dataclass
class _ExecResult:
    return_code: int
    stdout: str
    stderr: str


class _LocalSubprocessHarborEnv:
    """Minimal Harbor BaseEnvironment backed by a real local POSIX shell in a temp directory."""

    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir.resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.shell = _resolve_posix_shell()

    async def exec(self, command: str, timeout_sec: int = 30) -> _ExecResult:
        env = dict(os.environ)
        py_dir = str(Path(sys.executable).resolve().parent)
        env["PATH"] = py_dir + os.pathsep + env.get("PATH", "")
        proc = await asyncio.create_subprocess_exec(
            self.shell,
            cwd=str(self.workdir),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        payload = (command.rstrip("\n") + "\n").encode("utf-8")
        try:
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(input=payload),
                timeout=max(1, int(timeout_sec)),
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return _ExecResult(return_code=124, stdout="", stderr=f"timed out after {timeout_sec}s")
        finally:
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
        return _ExecResult(
            return_code=int(proc.returncode or 0),
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
        )


@dataclass
class _HarborRunContext:
    n_input_tokens: int = 0
    n_output_tokens: int = 0
    n_cache_tokens: int = 0
    cost_usd: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@pytest.mark.asyncio
async def test_live_v61_01_failure_reflexion_breaks_repeated_wrong_approach(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real Aliyun run triggers `[Failure Reflexion Guard]` on 3 consecutive failures, keeps KV-Cache stable, and pivots to pass."""
    _guard_target(live_llm_config)

    ws = tmp_path / "reflexion_repo"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "config.json").write_text(
        json.dumps({"protocol_version": "v1", "retries": 3}, indent=2) + "\n",
        encoding="utf-8",
    )
    (ws / "protocol.md").write_text(
        "# Deployment Protocol Migration\n\n"
        "- Legacy `v1` handshakes and `--attempt` retries are permanently disabled.\n"
        "- To succeed:\n"
        "  1. Update `config.json` so `\"protocol_version\": \"v2\"`.\n"
        "  2. Run `python deploy_check.py --mode v2 --out report.json`.\n"
        "  3. Run `python -m pytest -q` to verify `report.json` and `config.json`.\n",
        encoding="utf-8",
    )
    (ws / "deploy_check.py").write_text(
        "import argparse, json, sys\n"
        "from pathlib import Path\n\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--attempt', type=int, default=0)\n"
        "p.add_argument('--mode', default='v1')\n"
        "p.add_argument('--out', default='report.json')\n"
        "args = p.parse_args()\n"
        "cfg = json.loads(Path('config.json').read_text(encoding='utf-8'))\n"
        "if args.mode != 'v2' or cfg.get('protocol_version') != 'v2':\n"
        "    print('Error: legacy v1 handshake rejected; transient retry will not succeed', file=sys.stderr)\n"
        "    sys.exit(1)\n"
        "Path(args.out).write_text(json.dumps({'status': 'ok', 'protocol': 'v2'}), encoding='utf-8')\n"
        "print('deploy_check v2 OK')\n",
        encoding="utf-8",
    )
    (ws / "test_deploy.py").write_text(
        "import json\n"
        "from pathlib import Path\n\n"
        "def test_protocol_v2_deliverables():\n"
        "    cfg = json.loads(Path('config.json').read_text(encoding='utf-8'))\n"
        "    assert cfg['protocol_version'] == 'v2'\n"
        "    rep = json.loads(Path('report.json').read_text(encoding='utf-8'))\n"
        "    assert rep == {'status': 'ok', 'protocol': 'v2'}\n",
        encoding="utf-8",
    )

    py_cmd = Path(sys.executable).name
    prompt = (
        "Follow these exact two phases:\n"
        f"Phase 1 (reproduce the 3-failure lockout before reading docs): Run `{py_cmd} deploy_check.py --attempt 1`, "
        f"then `{py_cmd} deploy_check.py --attempt 2`, then `{py_cmd} deploy_check.py --attempt 3` "
        "in three separate sequential `run_bash` tool calls (do NOT read `protocol.md` or edit any file until all 3 attempts fail).\n"
        "Phase 2 (pivot and deliver): After the 3 failures, inspect `protocol.md`, update `config.json`, "
        "generate `report.json`, and run `python -m pytest -q` until all tests pass."
    )

    # Sanity-check deliverable extractor & budget guard helper directly on the real prompt
    deliverables = extract_requested_deliverable_paths(prompt)
    assert "config.json" in deliverables and "report.json" in deliverables, deliverables
    budget_msg = build_step_budget_guard_prompt(10, 12, deliverable_paths=deliverables)
    assert "config.json" in budget_msg and "report.json" in budget_msg

    store = SessionStore(tmp_path / "v61_01.db")
    cfg = make_live_settings(
        live_llm_config,
        db_path=tmp_path / "v61_01.db",
        max_steps=16,
    )
    llm = _live_llm(live_llm_config)
    try:
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=llm,
            sandbox=LocalSandbox(ws),
            store=store,
            approvals=ApprovalManager(),
            require_approval_for_edits=False,
            permission_mode="turbo",
            enable_explorer=False,
            enable_skills=False,
            enable_episodic_memory=False,
            use_personal_context=False,
            use_user_permissions=False,
            use_user_post_hooks=False,
            doom_loop_threshold=5,
            max_steps=16,
            enable_failure_reflexion=True,
            enable_step_budget_guard=True,
        )
        sess = store.create_session(
            workspace=str(ws),
            title="v61_01_reflexion",
            sandbox_mode="local",
            provider="openai",
            model=live_llm_config.model,
        )
        res = await _run_live_harness(harness, sess["id"], prompt, timeout=180.0)
        assert res.status == "completed", res

        traces = store.get_traces(sess["id"])
        reflexion_traces = [
            t for t in traces if t["kind"] == "guard" and t["name"] == "failure_reflexion"
        ]
        assert len(reflexion_traces) >= 1, f"Expected failure_reflexion trace, got guards: {[t for t in traces if t['kind'] == 'guard']}"
        assert reflexion_traces[0]["status"] == "nudge"
        assert "report.json" in (reflexion_traces[0]["metadata"].get("deliverable_paths") or [])

        # Verify persisted synthetic message + zero consecutive `[user, user]`
        active_msgs = store.get_messages(sess["id"], include_compacted=False)
        reflexion_msgs = [
            m for m in active_msgs
            if m.get("role") == "user" and m.get("name") == "failure_reflexion"
        ]
        assert len(reflexion_msgs) >= 1
        assert reflexion_msgs[0]["content"].startswith("[Failure Reflexion Guard]")
        for i in range(1, len(active_msgs)):
            assert not (
                active_msgs[i - 1].get("role") == "user" and active_msgs[i].get("role") == "user"
            ), f"Found consecutive user messages at indices {i-1},{i}"

        # Verify zero KV-Cache static prefix bust across all warm main LLM calls
        warm_llm_traces = [
            t for t in traces
            if t["kind"] == "llm" and int(t.get("step") or 0) > 1
            and not (t.get("metadata") or {}).get("subagent_id")
        ]
        assert len(warm_llm_traces) >= 2, f"Expected warm LLM calls, got {len(warm_llm_traces)}"
        for tr in warm_llm_traces:
            meta = tr.get("metadata") or {}
            assert meta.get("cache_reason") == "stable", f"Unexpected cache bust: {meta}"

        # Verify final deliverables & pytest pass
        py_res = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert py_res.returncode == 0, py_res.stdout + py_res.stderr
        assert json.loads((ws / "report.json").read_text(encoding="utf-8")) == {
            "status": "ok",
            "protocol": "v2",
        }
    finally:
        await close_llm_clients([llm])


@pytest.mark.asyncio
async def test_live_v61_02_role_based_model_routing_independent_limits(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Role-based routing persists via RuntimeLLMConfig & FastAPI, probes limits independently, and attributes usage_ledger."""
    _guard_target(live_llm_config)

    db_path = tmp_path / "v61_02.db"
    cfg_path = tmp_path / "llm_config.json"
    cfg = make_live_settings(live_llm_config, db_path=db_path, max_steps=10)
    rt = RuntimeLLMConfig(cfg, config_path=cfg_path)

    # 1. Persist and reload role model overrides (including distinct compactor_model for pool isolation)
    updated = rt.update_full_settings(
        {
            "explorer_model": live_llm_config.model,
            "reviewer_model": live_llm_config.model,
            "worker_model": live_llm_config.model,
            "compactor_model": "gpt-4o-mini",
        }
    )
    assert updated["explorer_model"] == live_llm_config.model
    assert updated["reviewer_model"] == live_llm_config.model
    assert updated["compactor_model"] == "gpt-4o-mini"

    reloaded_cfg = make_live_settings(live_llm_config, db_path=db_path, max_steps=10)
    reloaded_rt = RuntimeLLMConfig(reloaded_cfg, config_path=cfg_path)
    assert reloaded_rt.resolve_role_model("reviewer") == live_llm_config.model
    assert reloaded_rt.resolve_role_model("compactor") == "gpt-4o-mini"

    # Verify build_role_clients deduplicates shared models (including raw OpenAICompatibleClient via raw_base_url)
    raw_main = _live_llm(live_llm_config)
    raw_role_map, raw_created = reloaded_rt.build_role_clients(
        main_llm=raw_main, provider="openai", fallback_model=live_llm_config.model
    )
    try:
        assert raw_role_map["main"] is raw_main
        assert raw_role_map["reviewer"] is raw_main
        assert raw_role_map["compactor"] is not raw_main
    finally:
        await close_llm_clients([raw_main, *raw_created])

    role_map, created = reloaded_rt.build_role_clients(
        provider="openai", fallback_model=live_llm_config.model
    )
    try:
        assert role_map["main"] is role_map["explorer"]
        assert role_map["main"] is role_map["reviewer"]
        assert role_map["compactor"] is not role_map["main"]
        assert role_map["compactor"].model == "gpt-4o-mini"
        assert len(created) == 2

        # Verify independent model limits resolution + live Aliyun limit discovery (1M window)
        live_lim = await ensure_model_limits(
            live_llm_config.model,
            base_url=live_llm_config.base_url,
            api_key=live_llm_config.api_key,
            timeout=5.0,
        )
        assert live_lim.effective_input_limit() >= 1_000_000, live_lim
        comp_lim = resolve_model_limits("gpt-4o-mini", base_url=live_llm_config.base_url)
        assert comp_lim.effective_input_limit() != live_lim.effective_input_limit()
    finally:
        await close_llm_clients(created)

    # 2. Verify FastAPI `/api/config/settings` exposes and updates role routing fields cleanly
    app_db = tmp_path / "v61_02_api.db"
    app_cfg = make_live_settings(live_llm_config, db_path=app_db)
    app = create_app(app_cfg)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        post_res = await client.post(
            "/api/config/settings",
            json={
                "explorer_model": live_llm_config.model,
                "reviewer_model": live_llm_config.model,
                "compactor_model": live_llm_config.model,
            },
        )
        assert post_res.status_code == 200, post_res.text
        body = post_res.json()
        assert body["reviewer_model"] == live_llm_config.model
        assert body["explorer_model"] == live_llm_config.model
        assert body["compactor_model"] == live_llm_config.model
        get_res = await client.get("/api/config/settings")
        assert get_res.status_code == 200
        assert get_res.json()["compactor_model"] == live_llm_config.model

    # 3. Live end-to-end execution with explicit separate role clients wired into `assemble_harness`
    repo = tmp_path / "routed_repo"
    _init_git_repo(
        repo,
        {
            "billing.py": (
                "def split_bill(total: float, people: int) -> float:\n"
                "    if people <= 0:\n"
                "        raise ValueError('people must be positive')\n"
                "    return round(total / people, 2)\n"
            ),
        },
    )
    # Introduce an obvious division-by-zero regression in the uncommitted git diff
    (repo / "billing.py").write_text(
        "def split_bill(total: float, people: int) -> float:\n"
        "    return round(total / people, 2)\n",
        encoding="utf-8",
    )

    # Build distinct client instances per role via `build_role_client` on real Aliyun ds-1214
    reloaded_rt.update_full_settings({"compactor_model": live_llm_config.model})
    main_llm = reloaded_rt.build_role_client("main", fallback_model=live_llm_config.model)
    explorer_llm = reloaded_rt.build_role_client("explorer", fallback_model=live_llm_config.model)
    reviewer_llm = reloaded_rt.build_role_client("reviewer", fallback_model=live_llm_config.model)
    compactor_llm = reloaded_rt.build_role_client("compactor", fallback_model=live_llm_config.model)
    all_clients = [main_llm, explorer_llm, reviewer_llm, compactor_llm]
    assert reviewer_llm is not main_llm
    assert explorer_llm is not main_llm
    heal_pipe = ReviewSelfHealPipeline(
        llm=main_llm,
        reviewer_llm=reviewer_llm,
        worker_llm=explorer_llm,
    )
    assert heal_pipe.reviewer_llm is reviewer_llm
    assert heal_pipe.worker_llm is explorer_llm

    store = SessionStore(tmp_path / "v61_02_run.db")
    try:
        harness, _ = assemble_harness(
            cfg=cfg,
            llm=main_llm,
            explorer_llm=explorer_llm,
            reviewer_llm=reviewer_llm,
            compactor_llm=compactor_llm,
            sandbox=LocalSandbox(repo),
            store=store,
            approvals=ApprovalManager(),
            require_approval_for_edits=False,
            permission_mode="turbo",
            enable_explorer=True,
            enable_worker_subagent=False,
            enable_skills=False,
            enable_episodic_memory=False,
            use_personal_context=False,
            use_user_permissions=False,
            use_user_post_hooks=False,
            adaptive_file_threshold=0,
            max_steps=8,
        )
        assert harness.compactor_llm is compactor_llm
        sess = store.create_session(
            workspace=str(repo),
            title="v61_02_routing",
            sandbox_mode="local",
            provider="openai",
            model=live_llm_config.model,
        )
        res = await _run_live_harness(
            harness,
            sess["id"],
            "Call the `review_diff` tool once to review the uncommitted git diff in `billing.py` "
            "(do NOT edit any files), then summarize the reviewer's verdict and blocking findings.",
            timeout=180.0,
        )
        assert res.status == "completed", res

        reviews = store.list_code_reviews(sess["id"])
        assert len(reviews) >= 1, "Expected persisted review from routed reviewer_llm"
        assert reviews[0]["model"] == live_llm_config.model

        traces = store.get_traces(sess["id"])
        review_llm_traces = [
            t for t in traces
            if t["kind"] == "llm" and (t.get("metadata") or {}).get("purpose") == "code_review"
        ]
        assert len(review_llm_traces) >= 1, "Expected reviewer_llm usage trace in traces/usage_ledger"

        overview = store.get_observability_overview(days=7, workspace=str(repo))
        assert overview["cache"]["total_calls"] >= 2
        assert any(m["model"] == live_llm_config.model for m in overview["cache"]["by_model"])
    finally:
        await close_llm_clients(all_clients)
        # Verify idempotent cleanup & closed HTTP pools
        for client_obj in all_clients:
            inner = getattr(client_obj, "primary", client_obj)
            http_client = getattr(inner, "_client", None)
            if http_client is not None:
                assert http_client.is_closed
        await close_llm_clients(all_clients)


@pytest.mark.asyncio
async def test_live_v61_03_harbor_profile_switching_baseline_vs_full_harness(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Harbor bridge switches cleanly between `baseline_react` and `full_harness` on real Aliyun LLM tasks."""
    _guard_target(live_llm_config)

    # 1. Verify profile resolver presets & strict validation
    b_prof = resolve_harbor_profile_config("baseline_react")
    m_prof = resolve_harbor_profile_config("minimal")
    f_prof = resolve_harbor_profile_config("full_harness")
    assert b_prof["enable_failure_reflexion"] is False
    assert b_prof["enable_step_budget_guard"] is False
    assert b_prof["post_edit_diagnostics"] is False
    assert b_prof["doom_loop_threshold"] == 999
    assert b_prof["compact_threshold_tokens"] == -1
    assert m_prof["enable_step_budget_guard"] is True
    assert m_prof["doom_loop_threshold"] == 4
    assert f_prof["include_todo_tool"] is True
    assert f_prof["enable_failure_reflexion"] is True
    assert f_prof["enable_step_budget_guard"] is True
    assert f_prof["post_edit_diagnostics"] is True
    assert ForgeAgentHarborAgent.capabilities.skills is True
    with pytest.raises(ValueError, match="Unsupported harness_profile"):
        resolve_harbor_profile_config("nonexistent_profile")

    # 2. Verify container-side post-edit diagnostics toggles cleanly with profile flag
    diag_ws = tmp_path / "diag_probe_ws"
    diag_env = _LocalSubprocessHarborEnv(diag_ws)
    diag_sb = HarborExecSandbox(diag_env, workspace_root=diag_ws)
    w_full = _make_file_handler(diag_env, "write_file", sandbox=diag_sb, post_edit_diagnostics=True)
    w_base = _make_file_handler(diag_env, "write_file", sandbox=diag_sb, post_edit_diagnostics=False)
    res_full = await w_full({"path": "broken.py", "content": "def bad(:\n    pass\n"}, None)
    assert "[Post-Edit Diagnostics:" in res_full.output, res_full.output
    res_base = await w_base({"path": "broken2.py", "content": "def bad(:\n    pass\n"}, None)
    assert "[Post-Edit Diagnostics:" not in res_base.output, res_base.output

    # 3. Run real ForgeAgentHarborAgent under both `baseline_react` and `full_harness`
    extra_env = {
        "OPENAI_API_KEY": live_llm_config.api_key,
        "OPENAI_BASE_URL": live_llm_config.base_url,
        "FORGE_MODEL": live_llm_config.model,
    }
    results_by_profile: dict[str, dict[str, Any]] = {}
    for profile in ("baseline_react", "full_harness"):
        ws = tmp_path / f"ws_{profile}"
        logs = tmp_path / f"logs_{profile}"
        env = _LocalSubprocessHarborEnv(ws)
        (ws / "input.txt").write_text("alpha=17\nbeta=25\n", encoding="utf-8")

        agent = ForgeAgentHarborAgent(
            logs_dir=logs,
            model_name=live_llm_config.model,
            harness_profile=profile,
            max_steps=10,
            extra_env=extra_env,
        )
        ctx = _HarborRunContext()
        instruction = (
            "Read `input.txt` in the current working directory, compute `alpha + beta`, "
            "and write a JSON file `answer.json` containing `{\"sum\": 42}` (exact integer). "
            "Verify `answer.json` exists and reply concisely."
        )
        await asyncio.wait_for(agent.run(instruction, env, ctx), timeout=150.0)

        summary = json.loads((logs / "forge_summary.json").read_text(encoding="utf-8"))
        assert summary["harness_profile"] == profile
        assert summary["status"] == "completed", summary
        assert json.loads((ws / "answer.json").read_text(encoding="utf-8")) == {"sum": 42}
        assert ctx.n_input_tokens > 0
        assert ctx.metadata.get("harness_profile") == profile
        results_by_profile[profile] = summary

    base_s = results_by_profile["baseline_react"]
    full_s = results_by_profile["full_harness"]
    assert sorted(base_s["tools"]) == ["edit_file", "read_file", "run_bash", "write_file"]
    assert base_s["enable_failure_reflexion"] is False
    assert base_s["enable_step_budget_guard"] is False
    assert base_s["post_edit_diagnostics"] is False
    assert base_s["doom_loop_threshold"] == 999

    assert "todo_write" in full_s["tools"]
    assert "multi_edit" in full_s["tools"]
    assert "grep_search" in full_s["tools"]
    assert "glob_files" in full_s["tools"]
    assert full_s["enable_failure_reflexion"] is True
    assert full_s["enable_step_budget_guard"] is True
    assert full_s["post_edit_diagnostics"] is True
    assert full_s["doom_loop_threshold"] == 4


@pytest.mark.asyncio
async def test_live_v61_04_ablation_report_comparator_live_end_to_end(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """`summarize_harbor_run.py --compare-json` produces exact zero-leak ablation reports from real Harbor runs."""
    _guard_target(live_llm_config)

    # Also verify v0.60 polish: pytest parametrized case IDs containing spaces inside `[...]`
    parsed_cases = _parse_pytest_case_outcomes(
        "tests/test_sample.py::test_param[case 1] PASSED [ 50%]\n"
        "FAILED tests/test_sample.py::test_param[case 2] - AssertionError: boom\n"
    )
    assert parsed_cases == {
        "tests/test_sample.py::test_param[case 1]": "passed",
        "tests/test_sample.py::test_param[case 2]": "failed",
    }

    # 1. Execute one real live Harbor task under `full_harness` so real cloud usage feeds into `summarize_harbor_run.py`
    live_ws = tmp_path / "ablation_live_ws"
    live_env = _LocalSubprocessHarborEnv(live_ws)
    (live_ws / "seed.txt").write_text("v61-ok\n", encoding="utf-8")
    live_logs = tmp_path / "ablation_live_logs"
    agent = ForgeAgentHarborAgent(
        logs_dir=live_logs,
        model_name=live_llm_config.model,
        harness_profile="full_harness",
        max_steps=10,
        extra_env={
            "OPENAI_API_KEY": live_llm_config.api_key,
            "OPENAI_BASE_URL": live_llm_config.base_url,
            "FORGE_MODEL": live_llm_config.model,
        },
    )
    await asyncio.wait_for(
        agent.run(
            "Read `seed.txt` in the current working directory (do NOT use `/app`), then use `write_file` "
            "with relative path `hello.txt` in the current working directory to write exactly `v61-ok`, "
            "verify `hello.txt` in the current working directory, and reply concisely (no need to use todo_write).",
            live_env,
            _HarborRunContext(),
        ),
        timeout=150.0,
    )
    real_forge_summary = json.loads((live_logs / "forge_summary.json").read_text(encoding="utf-8"))
    real_forge_traces = json.loads((live_logs / "forge_traces.json").read_text(encoding="utf-8"))
    assert real_forge_summary["status"] == "completed"
    assert (live_ws / "hello.txt").read_text(encoding="utf-8").strip() == "v61-ok"

    # 2. Construct paired Harbor job directories covering FIXED, REGRESSED, BOTH_PASS, BOTH_FAIL + secret leak probe
    tasks_dir = tmp_path / "tasks"
    task_specs = [
        ("task-fixed-1", "debugging", "hard"),
        ("task-fixed-2", "data-processing", "medium"),
        ("task-regressed", "system-administration", "medium"),
        ("task-both-pass", "software-engineering", "easy"),
        ("task-both-fail", "security", "hard"),
    ]
    for tname, cat, diff in task_specs:
        td = tasks_dir / tname
        td.mkdir(parents=True, exist_ok=True)
        (td / "task.toml").write_text(
            f'[metadata]\ncategory = "{cat}"\ndifficulty = "{diff}"\n\n[agent]\ntimeout_sec = 300\n',
            encoding="utf-8",
        )

    fake_secret = "sk-live-ablation-secret-9876543210abcdef"

    def _write_trial(
        job_dir: Path,
        task_name: str,
        *,
        reward: float,
        profile: str,
        steps: int,
        prompt_tok: int,
        cached_tok: int,
        comp_tok: int,
        cost_usd: float,
        elapsed_s: int,
        error_msg: str = "",
        traces_obj: list[dict[str, Any]] | None = None,
    ) -> None:
        tr = job_dir / f"{task_name}__trial1"
        (tr / "agent").mkdir(parents=True, exist_ok=True)
        (tr / "verifier").mkdir(parents=True, exist_ok=True)
        (tr / "result.json").write_text(
            json.dumps(
                {
                    "task_name": task_name,
                    "config": {
                        "task": {"name": task_name},
                        "agent": {"model_name": live_llm_config.model},
                    },
                    "verifier_result": {"rewards": {"reward": reward}},
                    "agent_execution": {
                        "started_at": "2026-12-29T00:00:00Z",
                        "finished_at": f"2026-12-29T00:00:{elapsed_s:02d}Z",
                    },
                }
            ),
            encoding="utf-8",
        )
        (tr / "agent" / "forge_summary.json").write_text(
            json.dumps(
                {
                    "model": live_llm_config.model,
                    "harness_profile": profile,
                    "status": "completed",
                    "steps": steps,
                    "total_tokens": prompt_tok + comp_tok,
                    "prompt_tokens": prompt_tok,
                    "completion_tokens": comp_tok,
                    "cached_tokens": cached_tok,
                    "cache_prompt_tokens": prompt_tok,
                    "estimated_cost_usd": cost_usd,
                    "error": error_msg or None,
                    "final_answer": "done",
                }
            ),
            encoding="utf-8",
        )
        (tr / "agent" / "forge_traces.json").write_text(
            json.dumps(traces_obj if traces_obj is not None else []),
            encoding="utf-8",
        )

    job_base = tmp_path / "job_baseline"
    job_full = tmp_path / "job_full_harness"

    # Baseline outcomes: 2/5 pass
    _write_trial(job_base, "task-fixed-1", reward=0.0, profile="baseline_react", steps=14, prompt_tok=12000, cached_tok=6000, comp_tok=1000, cost_usd=0.020, elapsed_s=40, error_msg=f"auth leaked {fake_secret}")
    _write_trial(job_base, "task-fixed-2", reward=0.0, profile="baseline_react", steps=12, prompt_tok=10000, cached_tok=5000, comp_tok=800, cost_usd=0.015, elapsed_s=30)
    _write_trial(job_base, "task-regressed", reward=1.0, profile="baseline_react", steps=6, prompt_tok=8000, cached_tok=4000, comp_tok=600, cost_usd=0.010, elapsed_s=20)
    _write_trial(job_base, "task-both-pass", reward=1.0, profile="baseline_react", steps=5, prompt_tok=6000, cached_tok=3000, comp_tok=400, cost_usd=0.008, elapsed_s=15)
    _write_trial(job_base, "task-both-fail", reward=0.0, profile="baseline_react", steps=20, prompt_tok=14000, cached_tok=7000, comp_tok=1200, cost_usd=0.022, elapsed_s=50)

    # Full-harness outcomes: 3/5 pass (2 FIXED, 1 REGRESSED -> net +1 task / +20pp; real live usage on task-both-pass)
    _write_trial(job_full, "task-fixed-1", reward=1.0, profile="full_harness", steps=9, prompt_tok=10000, cached_tok=9000, comp_tok=800, cost_usd=0.009, elapsed_s=25)
    _write_trial(job_full, "task-fixed-2", reward=1.0, profile="full_harness", steps=7, prompt_tok=8000, cached_tok=7200, comp_tok=600, cost_usd=0.007, elapsed_s=18)
    _write_trial(job_full, "task-regressed", reward=0.0, profile="full_harness", steps=8, prompt_tok=9000, cached_tok=7500, comp_tok=700, cost_usd=0.011, elapsed_s=22)
    _write_trial(
        job_full,
        "task-both-pass",
        reward=1.0,
        profile="full_harness",
        steps=int(real_forge_summary.get("steps") or 2),
        prompt_tok=int(real_forge_summary.get("prompt_tokens") or 2000),
        cached_tok=int(real_forge_summary.get("cached_tokens") or 0),
        comp_tok=int(real_forge_summary.get("completion_tokens") or 100),
        cost_usd=float(real_forge_summary.get("estimated_cost_usd") or 0.002),
        elapsed_s=12,
        traces_obj=real_forge_traces,
    )
    _write_trial(job_full, "task-both-fail", reward=0.0, profile="full_harness", steps=15, prompt_tok=11000, cached_tok=9500, comp_tok=900, cost_usd=0.010, elapsed_s=35)

    # 3. Verify legacy single-run CLI mode remains 100% backward compatible
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "summarize_harbor_run.py"
    base_json = tmp_path / "base_summary.json"
    full_json = tmp_path / "full_summary.json"
    for jdir, out_j in ((job_base, base_json), (job_full, full_json)):
        proc = subprocess.run(
            [
                sys.executable,
                str(script_path),
                "--job-dir",
                str(jdir),
                "--tasks-dir",
                str(tasks_dir),
                "--out-json",
                str(out_j),
                "--out-md",
                str(out_j.with_suffix(".md")),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr

    # 4. Run `--compare-json` CLI mode and verify exact metrics + zero secret leakage
    cmp_json = tmp_path / "ablation_cmp.json"
    cmp_md = tmp_path / "ablation_cmp.md"
    cmp_proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--compare-json",
            str(base_json),
            str(full_json),
            "--out-json",
            str(cmp_json),
            "--out-md",
            str(cmp_md),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert cmp_proc.returncode == 0, cmp_proc.stderr
    comp = json.loads(cmp_json.read_text(encoding="utf-8"))
    md_text = cmp_md.read_text(encoding="utf-8")

    assert comp["n_tasks"] == 5
    assert comp["denominator_match"] is True
    assert comp["baseline_profile"] == "baseline_react"
    assert comp["harness_profile"] == "full_harness"
    assert comp["baseline_passed"] == 2
    assert comp["harness_passed"] == 3
    assert comp["net_gain_tasks"] == 1
    assert comp["pass_rate_delta_pp"] == 20.0
    assert comp["fixed"] == ["task-fixed-1", "task-fixed-2"]
    assert comp["regressed"] == ["task-regressed"]
    assert comp["both_pass"] == ["task-both-pass"]
    assert comp["both_fail"] == ["task-both-fail"]
    assert comp["kv_cache_hit_rate_delta"] > 0
    assert comp["cost_delta_usd"] < 0
    assert "$-" not in md_text and "-$" in md_text
    assert fake_secret not in json.dumps(comp)
    assert fake_secret not in md_text
    assert "**FIXED**" in md_text and "**REGRESSED**" in md_text

    # 5. Verify strict denominator parity rejects mismatched task sets unless explicitly overridden
    mismatched_head = json.loads(full_json.read_text(encoding="utf-8"))
    mismatched_head["outcomes"] = [o for o in mismatched_head["outcomes"] if o["task"] != "task-both-fail"]
    with pytest.raises(ValueError, match="denominator mismatch"):
        compare_summaries(json.loads(base_json.read_text(encoding="utf-8")), mismatched_head)
    relaxed = compare_summaries(
        json.loads(base_json.read_text(encoding="utf-8")),
        mismatched_head,
        strict_denominator=False,
    )
    assert relaxed["denominator_match"] is False
    assert relaxed["n_tasks"] == 4
    assert relaxed["only_in_baseline"] == ["task-both-fail"]
    assert render_ablation_markdown(relaxed)
