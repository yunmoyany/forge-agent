"""v0.61 Audit-Hardening Real Cloud API E2E Tests (`pytest -m live`).

100% real cloud LLM calls via Aliyun Qianwen OpenAI-compatible gateway (`deepseek-v4.1-flash-1214`),
zero offline mock test suites. Covers the cross-model audit findings fixed after v0.61.0:
1. `ReviewSelfHealPipeline` / FastAPI `/review-and-fix` security `verify_cmd` policy gate, false-convergence
   prevention after failed verify, worker `record_usage` trace/ledger accounting, role-client wiring.
2. Context compaction `[user, user]` coalescing, persistent checklist anchoring & `prune_tool_min_chars`,
   cross-provider probe key-leak prevention (`_resolve_compact_probe_info`) via real 2-turn LLM runs.
3. Parallel Worker DAG normalization & usage recording, batch handoff secret-path ADS protection,
   `RuntimeLLMConfig` atomic `update_full_settings` & pre-validated role client pool, checkpoint missing-content guard.
4. Reviewer untracked secret/symlink diff guard, cross-session handoff read block, crash-recovery checkpoint
   matching on failed edits, and hardened test-runner `/health` auth & pytest target/line parsing.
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
from forge_agent.core.checkpoints import rollback_checkpoint, version
from forge_agent.core.context import ContextManager, _resolve_compact_probe_info
from forge_agent.core.delivery_pipeline import ReviewSelfHealPipeline
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.orchestrator import ParallelWorkerOrchestrator, ParallelWorkerTask
from forge_agent.core.recovery import inspect_session_recovery
from forge_agent.core.reviewer import collect_workspace_git_diff
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.core.worker_handoff import _is_secret_rel, batch_adopt_worker_handoffs
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from scripts.test_runner_server import (
    _build_pytest_cmd,
    _parse_pytest_case_outcomes,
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


async def _auto_approve(_req: dict[str, Any]) -> ApprovalResult:
    return ApprovalResult(approved=True, comment="v61 audit live auto-approved")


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
    subprocess.run(["git", "config", "user.email", "audit@forge.local"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeAudit"], cwd=str(repo), check=True, capture_output=True)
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


def _api_cfg(live_cfg: LiveLLMConfig, db_path: Path):
    return make_live_settings(
        live_cfg,
        db_path,
        forge_tenant_rpm_limit=2000,
        forge_tenant_tpm_limit=20_000_000,
        forge_permission_mode="auto",
        forge_max_steps=18,
    )


def _assemble(live_cfg: LiveLLMConfig, cfg: Any, store: SessionStore, repo: Path, llm: Any, sid: str, max_steps: int = 12):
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
        use_personal_context=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        max_steps=max_steps,
        session_id=sid,
    )[0]


@pytest.mark.asyncio
async def test_live_v61_audit_01_self_heal_verify_policy_and_convergence(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """FastAPI /review-and-fix role+permission wiring, worker usage ledger traces, and verify_cmd policy block."""
    _guard_target(live_llm_config)
    repo = tmp_path / "heal_repo"
    _init_git_repo(
        repo,
        {
            "calc.py": "def ratio(a: float, b: float) -> float:\n    raise NotImplementedError\n",
            "test_calc.py": (
                "import pytest\n"
                "from calc import ratio\n\n"
                "def test_ratio():\n"
                "    assert ratio(10.0, 2) == 5.0\n"
                "    with pytest.raises(ValueError):\n"
                "        ratio(10.0, 0)\n"
            ),
        },
    )
    (repo / "calc.py").write_text(
        "def ratio(a: float, b: float) -> float:\n    return a / b  # BUG: zero division and negative input\n",
        encoding="utf-8",
    )
    secret_canary = "CANARY_SECRET_VALUE_99"
    (repo / ".env").write_text(f"API_TOKEN={secret_canary}\n", encoding="utf-8")
    cfg = _api_cfg(live_llm_config, tmp_path / "v61_audit_01.db")
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_s = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_s.status_code == 200, r_s.text
        sid = r_s.json()["session"]["id"]

        # 1) Legitimate verify command via HTTP endpoint (passes permission_store/mode/deny_data_dirs -> previously TypeError!).
        r_heal = await asyncio.wait_for(
            client.post(
                f"/api/sessions/{sid}/review-and-fix",
                json={
                    "instructions": (
                        "ratio(a, b) must raise ValueError when b == 0 and return a / b otherwise, passing test_calc.py."
                    ),
                    "focus_paths": ["calc.py", "test_calc.py"],
                    "max_fix_rounds": 2,
                    "verify_cmd": f'"{sys.executable}" -m pytest -q',
                },
            ),
            timeout=300.0,
        )
        assert r_heal.status_code == 200, r_heal.text
        pipe = r_heal.json()["pipeline"]
        assert pipe["converged"] is True, pipe
        assert pipe["final_verdict"] == "approve", pipe
        assert _run_pytest(repo).returncode == 0

        # Worker fix LLM calls must now be billed into traces & usage_ledger via record_usage.
        llm_traces = [t for t in store.get_traces(sid) if t.get("kind") == "llm"]
        assert len(llm_traces) >= 2, f"expected reviewer+worker LLM traces in session, got {len(llm_traces)}"

        # 2) Malicious verify_cmd reading .env is DENIED by SecurityPolicyHook and never leaks secret into verify_output.
        (repo / "calc.py").write_text(
            "def ratio(a: float, b: float) -> float:\n    return a / b  # BUG: zero division\n",
            encoding="utf-8",
        )
        llm = _live_llm(live_llm_config)
        try:
            evil_pipe = ReviewSelfHealPipeline(
                llm=llm,
                sandbox=LocalSandbox(repo),
                store=store,
                permission_mode="auto",
                deny_data_dirs=(tmp_path,),
            )
            evil_rep = await asyncio.wait_for(
                evil_pipe.run(
                    workspace_root=repo,
                    instructions="ratio(a, b) must raise ValueError when b == 0 and return a / b otherwise.",
                    focus_paths=["calc.py", "test_calc.py"],
                    max_fix_rounds=1,
                    verify_cmd="cat .env",
                    session_id=sid,
                    run_id="evil_verify_run",
                ),
                timeout=240.0,
            )
            d = evil_rep.to_dict()
            ver_entries = [r for r in d["rounds"] if r.get("verify_output")]
            assert ver_entries, f"expected verify output entries: {d}"
            assert any("blocked by security policy" in r["verify_output"] for r in ver_entries), ver_entries
            assert all(secret_canary not in (r.get("verify_output") or "") for r in d["rounds"])
            assert evil_rep.converged is False
        finally:
            await llm.aclose()


@pytest.mark.asyncio
async def test_live_v61_audit_02_context_compaction_and_prefix_stability_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real 2-turn LLM run with anchored checklist + emergency compaction leaving zero [user, user] and persisted prune floor."""
    _guard_target(live_llm_config)
    repo = tmp_path / "ctx_repo"
    _init_git_repo(repo, {"notes.py": "VALUE = 42\n", "README.md": "Context audit project.\n"})

    cfg = _api_cfg(live_llm_config, tmp_path / "v61_audit_02.db")
    store = SessionStore(cfg.resolved_db_path())
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    sid = sess["id"]
    store.set_todos(sid, [{"id": "t1", "content": "Inspect notes.py value", "status": "in_progress"}])

    llm = _live_llm(live_llm_config)
    try:
        harness = _assemble(live_cfg=live_llm_config, cfg=cfg, store=store, repo=repo, llm=llm, sid=sid)
        r1 = await _run_live_harness(harness, sid, "Read notes.py and tell me the exact value of VALUE in one sentence.")
        assert r1.status == "completed", r1

        # U1 must carry persisted [Active Task Checklist] attachment so Run 2 sees byte-identical U1.
        assert any(
            "[Active Task Checklist]" in str(v)
            for v in (harness.context._turn_attachments or {}).values()
        ), harness.context._turn_attachments

        r2 = await _run_live_harness(harness, sid, "Confirm again from notes.py the value of VALUE.")
        assert r2.status == "completed", r2

        # Add bulky tool outputs then run emergency overflow compaction -> prune_tool_min_chars persisted across runs.
        for i in range(4):
            store.append_message(
                sid,
                role="tool",
                content="x" * 1800 + f" chunk {i}",
                tool_call_id=f"tc_bulk_{i}",
                name="read_file",
            )
        cm = harness.context
        res_ec = cm.emergency_overflow_compact(store, sid, repo, "local", condense_all_tools=True)
        assert res_ec is not None and cm.prune_tool_min_chars == 600, (res_ec, cm.prune_tool_min_chars)

        # Fresh ContextManager binding same session must restore persisted prune_tool_min_chars == 600 and U1 checklist.
        cm2 = ContextManager(compact_threshold_tokens=600_000, prune_tool_min_chars=3000)
        cm2.bind_session(store, sid, repo, "local")
        assert cm2.prune_tool_min_chars == 600, cm2.prune_tool_min_chars
        assert any("[Active Task Checklist]" in str(v) for v in (cm2._turn_attachments or {}).values())

        msgs = cm2.to_openai_messages(store.get_messages(sid, include_compacted=False), repo, "local")
        for a, b in zip(msgs, msgs[1:]):
            assert not (a.get("role") == "user" and b.get("role") == "user"), (
                f"consecutive user messages emitted after compaction: {a.get('content', '')[:40]!r} -> {str(b.get('content'))[:40]!r}"
            )

        # Cross-provider probe resolution: fallback URL must never receive primary's API key.
        class _ClientStub:
            def __init__(self, url: str, model: str, key: str):
                self.raw_base_url = url
                self.base_url = url
                self.model = model
                self._api_key = key

        class _RouterStub:
            def __init__(self, clients, last_base_url):
                self.clients = clients
                self.model = clients[0].model
                self.last_base_url = last_base_url

        p_a = _ClientStub("https://provider-a.example/v1", "model-a", "sk-key-AAAA")
        p_b = _ClientStub("https://provider-b.example/v1", "model-b", "sk-key-BBBB")
        m1, u1, k1 = _resolve_compact_probe_info(_RouterStub([p_a, p_b], "https://provider-b.example/v1"))
        assert (m1, u1, k1) == ("model-b", "https://provider-b.example/v1", "sk-key-BBBB")
        m2, u2, k2 = _resolve_compact_probe_info(_RouterStub([p_a, p_b], "https://unmatched.example/v1"))
        assert k2 == "" and u2 == "https://unmatched.example/v1"

        # Post-compaction LLM turn must still complete cleanly (no HTTP 400 [user, user]).
        harness2 = _assemble(live_cfg=live_llm_config, cfg=cfg, store=store, repo=repo, llm=llm, sid=sid, max_steps=6)
        harness2.context = cm2
        r3 = await _run_live_harness(harness2, sid, "Reply with just the word READY.")
        assert r3.status == "completed", r3
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v61_audit_03_multi_agent_orchestration_and_handoff_safety_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Whitespace DAG normalization, worker LLM trace accounting, secret-path ADS guard, checkpoint & URL atomicity."""
    _guard_target(live_llm_config)
    repo = tmp_path / "orch_repo"
    _init_git_repo(
        repo,
        {
            "m1.py": "def v1() -> int:\n    return 0\n",
            "m2.py": "def v2() -> int:\n    return 0\n",
        },
    )
    store = SessionStore(tmp_path / "v61_audit_03.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    sid = sess["id"]

    llm = _live_llm(live_llm_config)
    try:
        orch = ParallelWorkerOrchestrator(llm=llm, sandbox=LocalSandbox(repo), store=store, max_concurrency=2, max_steps=10)
        tasks = [
            ParallelWorkerTask(id="  w_first  ", task="Edit ONLY m1.py so v1() returns 7. Do not run shell commands or touch other files; stop right after editing.", focus_paths=["m1.py"]),
            ParallelWorkerTask(id="w_second", depends_on=["  w_first  "], task="Edit ONLY m2.py so v2() returns 8. Do not run shell commands or touch other files; stop right after editing.", focus_paths=["m2.py"]),
        ]
        rep = await asyncio.wait_for(
            orch.run_batch(tasks, session_id=sid, run_id="run_orch_audit", auto_review=False),
            timeout=300.0,
        )
        assert rep.all_succeeded, rep.to_dict()
        hids = [o.handoff_id for o in rep.outcomes if o.handoff_id]
        assert len(hids) == 2
        assert rep.outcomes[0].task_id == "w_first", rep.outcomes[0].task_id

        # Standalone orchestrator (no caller parent_ctx) now persists worker LLM calls to session traces/ledger.
        llm_traces = [t for t in store.get_traces(sid) if t.get("kind") == "llm"]
        assert llm_traces, "worker LLM usage must be recorded in session traces"

        batch_res = await asyncio.wait_for(
            batch_adopt_worker_handoffs(
                store=store,
                main_workspace=repo,
                handoff_ids=hids,
                sandbox=LocalSandbox(repo),
                run_verification=False,
                expected_session_id=sid,
            ),
            timeout=120.0,
        )
        assert set(batch_res["adopted_paths"]) >= {"m1.py", "m2.py"}, batch_res

        # Secret path ADS / trailing dot variants are recognized as secret paths.
        assert _is_secret_rel(".env::$DATA") is True
        assert _is_secret_rel(".forge./llm_config.json") is True
        assert _is_secret_rel("normal_module.py") is False

        # Checkpoint missing before_content with existed=True must NEVER delete the user's file.
        keep_file = repo / "m1.py"
        keep_text = keep_file.read_text(encoding="utf-8")
        cp_bad = store.record_file_checkpoint(
            session_id=sid,
            run_id="run_missing_cp",
            step=1,
            tool_name="edit_file",
            rel_path="m1.py",
            existed=True,
            before_content=None,
            after_version=version(keep_text),
        )
        with pytest.raises(ValueError, match="缺少备份内容"):
            rollback_checkpoint(store, repo, cp_bad["id"])
        assert keep_file.read_text(encoding="utf-8") == keep_text

        # update_full_settings must validate ALL URLs before mutating any attribute in memory.
        llm_cfg = RuntimeLLMConfig(
            _api_cfg(live_llm_config, tmp_path / "rcfg.db"),
            config_path=tmp_path / "llm_config.json",
        )
        before_url = llm_cfg.base_url
        with pytest.raises(ValueError):
            llm_cfg.update_full_settings(
                {
                    "base_url": "https://example.invalid/v1",
                    "temperature": 0.7,
                    "otlp_endpoint": "ftp://invalid-otlp-scheme",
                }
            )
        assert llm_cfg.base_url == before_url, "base_url mutated despite invalid otlp_endpoint rejection"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v61_audit_04_review_security_recovery_and_test_runner_hardening_live(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Reviewer secret/untracked diff safety + real LLM review, recovery checkpoint non-stealing, runner hardening."""
    _guard_target(live_llm_config)
    repo = tmp_path / "rev_repo"
    _init_git_repo(repo, {"base.py": "def base() -> int:\n    return 1\n"})
    (repo / "base.py").write_text("def base() -> int:\n    return 2\n", encoding="utf-8")
    (repo / "extra_note.txt").write_text("Added helpful feature note.\n", encoding="utf-8")
    canary = "sk-livecanary9876543210abcdef"
    (repo / ".env").write_text(f"OPENAI_API_KEY={canary}\n", encoding="utf-8")

    diff_text, files = collect_workspace_git_diff(repo)
    assert "extra_note.txt" in files
    assert ".env" not in files
    assert canary not in diff_text

    cfg = _api_cfg(live_llm_config, tmp_path / "v61_audit_04.db")
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_s = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        sid = r_s.json()["session"]["id"]
        r_rev = await asyncio.wait_for(
            client.post(f"/api/sessions/{sid}/review", json={"instructions": "Briefly review the diff."}),
            timeout=180.0,
        )
        assert r_rev.status_code == 200, r_rev.text
        assert r_rev.json()["review"]["verdict"] in {"approve", "request_changes", "comment"}

        # Crash recovery: a failed edit_file (tc_err) must NOT consume cp_ok belonging to the successful edit (tc_ok).
        (repo / "foo.py").write_text("after\n", encoding="utf-8")
        r_s2 = await client.post(
            "/api/sessions",
            json={"workspace": str(repo), "provider": "openai", "model": live_llm_config.model},
        )
        sid2 = r_s2.json()["session"]["id"]
        store.append_message(sid2, role="user", content="Edit foo.py twice")
        tc_args = json.dumps({"path": "foo.py", "old_text": "before", "new_text": "after"})
        store.append_message(
            sid2,
            role="assistant",
            content="",
            tool_calls=[
                {"id": "tc_err", "type": "function", "function": {"name": "edit_file", "arguments": tc_args}},
                {"id": "tc_ok", "type": "function", "function": {"name": "edit_file", "arguments": tc_args}},
            ],
        )
        cp_ok = store.record_file_checkpoint(
            session_id=sid2,
            run_id="run_rcov",
            step=2,
            tool_name="edit_file",
            rel_path="foo.py",
            existed=True,
            before_content="before\n",
            after_version=version("after\n"),
        )
        store.add_trace(
            session_id=sid2, run_id="run_rcov", step=1, kind="tool", name="edit_file", status="error",
            metadata={"tool_call_id": "tc_err"},
        )
        store.add_trace(
            session_id=sid2, run_id="run_rcov", step=2, kind="tool", name="edit_file", status="ok",
            metadata={"tool_call_id": "tc_ok"},
        )
        store.append_message(sid2, role="tool", content="Error: stale read fingerprint mismatch", tool_call_id="tc_err", name="edit_file")
        store.append_message(sid2, role="tool", content="Edited 'foo.py' successfully", tool_call_id="tc_ok", name="edit_file")
        store.begin_run(sid2, "run_rcov", "Edit foo.py twice")

        rec = inspect_session_recovery(store, sid2, repo)
        fw_writes = [a for a in rec.get("completed_actions", []) if a.get("kind") == "file_write"]
        assert len(fw_writes) == 1 and fw_writes[0]["checkpoint_id"] == cp_ok["id"], fw_writes

    # Hardened test runner checks (isolated runs_dir, strict auth on /health, traversal block).
    try:
        _build_pytest_cmd("live", target="tests/../../outside.py")
        raise AssertionError("path traversal target must be rejected")
    except ValueError:
        pass
    parsed = _parse_pytest_case_outcomes(
        "tests/test_x.py::test_ok PASSED [ 50%]\n"
        "Error std::runtime_error passed\n"
        "http://[::1]:8000 failed\n"
    )
    assert parsed == {"tests/test_x.py::test_ok": "passed"}, parsed

    rapp = create_runner_app(require_write_token="tok_h", require_read_token=True, runs_dir=tmp_path / "runner_runs")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rapp), base_url="http://runner") as rc:
        assert (await rc.get("/health")).status_code == 401
        assert (await rc.get("/health", headers={"Authorization": "Bearer tok_h"})).status_code == 200
        cmp_resp = await rc.get(
            "/api/test-runs/compare",
            params={"base": "tr_missing1", "head": "tr_missing2"},
            headers={"Authorization": "Bearer tok_h"},
        )
        assert cmp_resp.status_code == 404
