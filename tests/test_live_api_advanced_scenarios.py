"""Advanced real-world cloud API E2E & stress test scenarios (`pytest -m live`).

12 tough, end-to-end engineering scenarios executed against the real cloud LLM API
(compaction preservation, todo+Stop delivery gates, scoped Git commit, Shadow Git
selective restore, Worker Handoff hunk-level conflict merge, FastAPI SSE HITL reject,
background ProcessManager lifecycle, nested subdir FORGE.md rules, Chinese UTF-8
codebase editing, async concurrency debugging, multi-file Node.js ESM bugfix, and
CLI REPL `/context` + HTML replay export).
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import ContextManager
from forge_agent.core.git_review import commit as git_review_commit
from forge_agent.core.git_review import review as git_review_inspect
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.loop import AgentHarness
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.shadow_git import (
    apply_restore,
    capture_workspace_change,
    capture_workspace_snapshot,
    preview_restore,
)
from forge_agent.core.subagent import WorkerSubagent
from forge_agent.core.worker_handoff import (
    adopt_worker_handoff,
    capture_worker_handoff,
    preview_worker_handoff,
)
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.sandbox.worktree import remove_worktree
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry, build_todo_write_tool
from forge_agent.tools.process_manager import get_process_manager
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


async def _async_git(ws: Path, *args: str, timeout: float = 15.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        "git",
        *args,
        cwd=str(ws),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return (
        proc.returncode if proc.returncode is not None else -1,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
    )


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "live@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeLive"], cwd=repo, check=True, capture_output=True)


# ==================== 01: REAL COMPACTION + FACT PRESERVATION ====================


@pytest.mark.asyncio
async def test_live_adv_01_context_compaction_triggers_and_preserves_facts(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Force real semantic compaction under a tight threshold and verify zero API errors + accurate post-compaction recall."""
    ws = tmp_path / "compact_live_ws"
    ws.mkdir()
    (ws / "retry_cfg.py").write_text(
        '"""Retry subsystem configuration."""\n'
        "RETRY_BACKOFF_MS = 475\n"
        + "\n".join(f"# retry padding documentation line {i}: backoff jitter notes" for i in range(60))
        + "\n",
        encoding="utf-8",
    )
    (ws / "circuit_cfg.py").write_text(
        '"""Circuit breaker configuration."""\n'
        "CIRCUIT_THRESHOLD = 9\n"
        + "\n".join(f"# circuit breaker state transition note {i}: half-open probe" for i in range(60))
        + "\n",
        encoding="utf-8",
    )
    (ws / "queue_cfg.py").write_text(
        '"""Queue partitioning configuration."""\n'
        "QUEUE_SHARDS = 16\n"
        + "\n".join(f"# shard rebalancing note {i}: consistent hash ring" for i in range(60))
        + "\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "compact_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        cm = ContextManager(compact_threshold_tokens=2200)
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            context_manager=cm,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=8,
        )
        r1 = await harness.run(
            sess["id"],
            "Read retry_cfg.py, circuit_cfg.py, and queue_cfg.py and write a detailed paragraph explaining each config file and its numeric constant.",
        )
        assert r1.status == "completed", r1

        r2 = await harness.run(
            sess["id"],
            "Compare how retry_cfg.py, circuit_cfg.py, and queue_cfg.py interact during high load in 6 bullet points.",
        )
        assert r2.status == "completed", r2

        r3 = await harness.run(
            sess["id"],
            "Reply with the exact 3 numbers for RETRY_BACKOFF_MS, CIRCUIT_THRESHOLD, and QUEUE_SHARDS.",
        )
        assert r3.status == "completed", r3
        assert "475" in r3.final_answer
        assert "9" in r3.final_answer
        assert "16" in r3.final_answer

        traces = store.get_traces(sess["id"])
        assert any(t["kind"] == "compaction" and t["status"] == "ok" for t in traces), (
            "Expected real context compaction to trigger under 2200-token threshold"
        )
    finally:
        await llm.aclose()


# ==================== 02: TODO_WRITE + STOP VERIFICATION DELIVERY GATE ====================


@pytest.mark.asyncio
async def test_live_adv_02_todo_write_and_stop_verification_delivery_gate(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM completes required todo items AND passes a configured Stop pytest gate -> acceptance='verified'."""
    ws = tmp_path / "todo_gate_ws"
    ws.mkdir()
    (ws / "stats_util.py").write_text(
        "def mean(nums: list[float]) -> float:\n"
        "    return sum(nums) / (len(nums) + 1)  # BUG\n\n"
        "def clamp(x: float, lo: float, hi: float) -> float:\n"
        "    if x < lo:\n"
        "        return hi  # BUG\n"
        "    if x > hi:\n"
        "        return lo  # BUG\n"
        "    return x\n",
        encoding="utf-8",
    )
    (ws / "test_stats_util.py").write_text(
        "from stats_util import mean, clamp\n\n"
        "def test_mean():\n"
        "    assert mean([2, 4, 6]) == 4.0\n\n"
        "def test_clamp():\n"
        "    assert clamp(-5, 0, 10) == 0\n"
        "    assert clamp(25, 0, 10) == 10\n"
        "    assert clamp(5, 0, 10) == 5\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "todo_gate.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    store.set_todos(
        sess["id"],
        [
            {"id": "t1", "content": "Fix mean() in stats_util.py", "status": "pending"},
            {"id": "t2", "content": "Fix clamp() in stats_util.py", "status": "pending"},
        ],
    )
    hook_store = PostHookStore(tmp_path / "hooks.json")
    hook_store.add_hook(name="pytest-stop", command="python -m pytest -q", event="Stop")

    reg = build_default_registry()
    reg.register(build_todo_write_tool(store))

    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=reg,
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            post_hooks=PostToolHookRunner(hook_store=hook_store),
            max_steps=12,
        )
        res = await harness.run(
            sess["id"],
            "Fix both bugs in stats_util.py so pytest passes, and call todo_write to mark tasks t1 and t2 as completed.",
            require_verification=True,
            required_task_ids=["t1", "t2"],
        )
        assert res.status == "completed", res
        assert res.acceptance == "verified", res
        todos = {t["id"]: t["status"] for t in store.get_todos(sess["id"])}
        assert todos.get("t1") == "completed" and todos.get("t2") == "completed"
    finally:
        await llm.aclose()


# ==================== 03: GIT REVIEW + SCOPED COMMIT AFTER REAL LLM EDIT ====================


@pytest.mark.asyncio
async def test_live_adv_03_git_review_and_scoped_commit_after_llm_edit(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM edits `app.py`; `git_review.commit` commits ONLY `app.py` and leaves user's `unrelated.txt` dirty."""
    repo = tmp_path / "git_commit_live"
    repo.mkdir()
    (repo / "app.py").write_text("def double(n: int) -> int:\n    return n + 1\n", encoding="utf-8")
    (repo / "unrelated.txt").write_text("original\n", encoding="utf-8")
    _git_init(repo)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)

    # User's unrelated dirty edit
    (repo / "unrelated.txt").write_text("user local WIP\n", encoding="utf-8")

    store = SessionStore(tmp_path / "git_commit.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(repo),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        res = await harness.run(
            sess["id"],
            "Fix double(n) in app.py to return n * 2. Do not modify unrelated.txt.",
        )
        assert res.status == "completed", res
        assert "n * 2" in (repo / "app.py").read_text(encoding="utf-8")

        rev = await git_review_inspect(repo, repo, _async_git, lambda _p: False)
        paths = {f["path"] for f in rev["files"]}
        assert {"app.py", "unrelated.txt"} <= paths

        class _CommitReq:
            preview_id = rev["preview_id"]
            paths = ["app.py"]
            message = "fix: double returns n * 2"

        await git_review_commit(repo, repo, _CommitReq(), _async_git, lambda _p: False)

        committed = subprocess.run(
            ["git", "show", "--name-only", "--pretty=format:", "HEAD"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip().splitlines()
        assert committed == ["app.py"]
        assert (repo / "unrelated.txt").read_text(encoding="utf-8") == "user local WIP\n"
    finally:
        await llm.aclose()


# ==================== 04: SHADOW GIT SELECTIVE RESTORE AFTER LLM BASH ====================


@pytest.mark.asyncio
async def test_live_adv_04_shadow_git_selective_restore_after_llm_bash(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM mutates two files via `run_bash`; Shadow Git selectively restores ONLY `revert_me.txt`."""
    ws = tmp_path / "shadow_live_ws"
    ws.mkdir()
    (ws / "revert_me.txt").write_text("BEFORE_REVERT\n", encoding="utf-8")
    (ws / "keep_me.txt").write_text("BEFORE_KEEP\n", encoding="utf-8")

    before = await capture_workspace_snapshot(ws)
    assert before is not None

    store = SessionStore(tmp_path / "shadow_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")]),
            max_steps=6,
        )
        res = await harness.run(
            sess["id"],
            "Use run_bash to overwrite revert_me.txt with 'AFTER_REVERT' and overwrite keep_me.txt with 'AFTER_KEEP'.",
        )
        assert res.status == "completed", res
        assert "AFTER_REVERT" in (ws / "revert_me.txt").read_text(encoding="utf-8")
        assert "AFTER_KEEP" in (ws / "keep_me.txt").read_text(encoding="utf-8")

        after, diff = await capture_workspace_change(ws, before)
        assert after is not None and "revert_me.txt" in diff and "keep_me.txt" in diff

        plan = await preview_restore(ws, before, after)
        undo_holder: dict[str, Any] = {}
        out = await apply_restore(
            ws,
            before,
            after,
            plan["preview_id"],
            ["revert_me.txt"],
            lambda old, new: undo_holder.setdefault("u", {"id": f"undo_{old[:8]}", "old": old, "new": new}),
        )
        assert out["paths"] == ["revert_me.txt"]
        assert (ws / "revert_me.txt").read_text(encoding="utf-8") == "BEFORE_REVERT\n"
        assert "AFTER_KEEP" in (ws / "keep_me.txt").read_text(encoding="utf-8")
    finally:
        await llm.aclose()


# ==================== 05: WORKER HANDOFF HUNK-LEVEL PARTIAL ADOPT WITH CONFLICT ====================


@pytest.mark.asyncio
async def test_live_adv_05_worker_handoff_hunk_level_partial_adopt_with_conflict(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real Worker edits top & bottom of a file; user concurrently modifies top -> preview marks conflict with
    adoptable_hunks=[1] -> hunk-level adopt merges bottom cleanly while preserving user's top edit!"""
    repo = tmp_path / "hunk_handoff_repo"
    repo.mkdir()
    base_lines = (
        ["TOP_SETTING = 'base_top'\n"]
        + [f"MIDDLE_{i} = {i}\n" for i in range(1, 25)]
        + ["BOTTOM_SETTING = 'base_bottom'\n"]
    )
    (repo / "settings_mod.py").write_text("".join(base_lines), encoding="utf-8")
    _git_init(repo)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base settings"], cwd=repo, check=True, capture_output=True)

    store = SessionStore(tmp_path / "hunk_handoff.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    worker = WorkerSubagent(llm=llm, sandbox=LocalSandbox(repo), max_steps=8)
    res = await worker.execute_task(
        task="Edit settings_mod.py: change TOP_SETTING to 'worker_top' and BOTTOM_SETTING to 'worker_bottom'. Do not touch MIDDLE_1..MIDDLE_24.",
        use_worktree=True,
        branch_name="live-hunk-merge",
    )
    try:
        assert res.worktree_path and Path(res.worktree_path).is_dir()
        handoff = await capture_worker_handoff(
            store=store,
            session_id=sess["id"],
            run_id="run_hunk_wh",
            subagent_id=res.subagent_id,
            main_workspace=repo,
            worktree_path=Path(res.worktree_path),
            worktree_branch=res.worktree_branch or "live-hunk-merge",
            base_commit=res.base_commit or "",
            worker_status=res.status,
        )
        # Concurrent user edit on TOP_SETTING ONLY in main workspace
        main_lines = list(base_lines)
        main_lines[0] = "TOP_SETTING = 'user_override_top'\n"
        (repo / "settings_mod.py").write_text("".join(main_lines), encoding="utf-8")

        preview = await preview_worker_handoff(repo, handoff)
        f_prev = next(f for f in preview["files"] if f["path"] == "settings_mod.py")
        assert f_prev["status"] == "conflict"
        assert len(f_prev["hunks"]) == 2
        assert f_prev["adoptable_hunks"] == [1], f_prev

        # Adopt ONLY clean hunk #1 (BOTTOM_SETTING)
        await adopt_worker_handoff(
            store=store,
            main_workspace=repo,
            handoff_id=handoff["id"],
            preview_id=preview["preview_id"],
            selected_hunks={"settings_mod.py": [1]},
            run_verification=False,
        )
        merged = (repo / "settings_mod.py").read_text(encoding="utf-8")
        assert "TOP_SETTING = 'user_override_top'" in merged
        assert "BOTTOM_SETTING = 'worker_bottom'" in merged
    finally:
        await llm.aclose()
        if res.worktree_path:
            await remove_worktree(repo, res.worktree_path, force=True)


# ==================== 06: FASTAPI SSE HITL APPROVAL REJECT FLOW ====================


@pytest.mark.asyncio
async def test_live_adv_06_fastapi_sse_hitl_approval_reject_flow(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real FastAPI SSE run pauses on `approval_required`, user rejects via HTTP POST, file stays untouched."""
    ws = tmp_path / "sse_hitl_ws"
    ws.mkdir()
    (ws / "guard.py").write_text("LOCKED = True\n", encoding="utf-8")

    cfg = make_live_settings(live_llm_config, tmp_path / "sse_hitl.db", forge_max_steps=6)
    app = create_app(cfg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_sess = await client.post(
            "/api/sessions",
            json={
                "workspace": str(ws),
                "provider": "openai",
                "model": live_llm_config.model,
                "sandbox_mode": "local",
            },
        )
        assert r_sess.status_code == 200
        sid = r_sess.json()["session"]["id"]

        r_run = await client.post(
            f"/api/sessions/{sid}/runs",
            json={
                "prompt": "Use edit_file to change LOCKED = True to LOCKED = False in guard.py. If rejected, stop and acknowledge the rejection without retrying.",
                "require_approval_for_edits": True,
                "permission_mode": "strict",
            },
        )
        assert r_run.status_code == 200, r_run.text
        run_id = r_run.json()["run_id"]

        seen_events: list[str] = []
        rejected_ids: list[str] = []

        async def _poll_and_reject_approvals() -> None:
            # httpx.ASGITransport buffers SSE streams until completion, so approve/reject
            # concurrently via the session detail endpoint while the SSE stream awaits finish.
            deadline = asyncio.get_running_loop().time() + 75.0
            while asyncio.get_running_loop().time() < deadline:
                detail = (await client.get(f"/api/sessions/{sid}")).json()
                for apr in detail.get("pending_approvals") or []:
                    aid = apr.get("id")
                    if aid and aid not in rejected_ids:
                        rejected_ids.append(aid)
                        r_dec = await client.post(
                            f"/api/approvals/{aid}",
                            json={"approved": False, "comment": "Denied by live SSE E2E test"},
                        )
                        assert r_dec.status_code == 200, r_dec.text
                if not detail.get("active_run_id") and rejected_ids:
                    break
                await asyncio.sleep(0.35)

        async def _consume_sse() -> None:
            async with client.stream("GET", f"/api/runs/{run_id}/events") as resp:
                assert resp.status_code == 200
                async for line in resp.aiter_lines():
                    if line.startswith("event: "):
                        seen_events.append(line.removeprefix("event: ").strip())

        poller = asyncio.create_task(_poll_and_reject_approvals())
        try:
            await asyncio.wait_for(_consume_sse(), timeout=90.0)
        finally:
            poller.cancel()
            await asyncio.gather(poller, return_exceptions=True)

        assert rejected_ids, "Expected HITL approval_required to be triggered and rejected"
        assert "approval_required" in seen_events
        assert "approval_resolved" in seen_events
        assert "run_completed" in seen_events
        assert (ws / "guard.py").read_text(encoding="utf-8") == "LOCKED = True\n"


# ==================== 07: BACKGROUND PROCESS MANAGER LIFECYCLE ====================


@pytest.mark.asyncio
async def test_live_adv_07_background_process_manager_live_log_and_kill(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM starts a background daemon via `process_start`, reads `process_output`, extracts token, and calls `process_kill`."""
    ws = tmp_path / "bg_proc_ws"
    ws.mkdir()
    (ws / "heartbeat.py").write_text(
        "import sys, time\n"
        "print('READY BOOT_TOKEN=BG_7741', flush=True)\n"
        "for i in range(60):\n"
        "    print(f'tick={i}', flush=True)\n"
        "    time.sleep(0.5)\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "bg_proc.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")]),
            max_steps=10,
        )
        res = await asyncio.wait_for(
            harness.run(
                sess["id"],
                "Start `python heartbeat.py` in the background using run_bash with background=true, inspect its output with process_output to read BOOT_TOKEN, stop it with process_kill, and report the exact BOOT_TOKEN.",
            ),
            timeout=120.0,
        )
        assert res.status == "completed", res
        assert "BG_7741" in res.final_answer
        # Verify zero running processes leaked for this run
        pm = get_process_manager()
        running = [p for p in pm.list_processes() if p.get("run_id") == res.run_id and p.get("status") == "running"]
        assert running == []
    finally:
        await llm.aclose()


# ==================== 08: NESTED SUBDIR FORGE.MD TAIL RULE ====================


@pytest.mark.asyncio
async def test_live_adv_08_nested_subdir_forge_md_dynamic_tail_rule(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM touching `payments/ledger.py` dynamically activates `payments/FORGE.md` tail rule without activating `docs/FORGE.md`."""
    ws = tmp_path / "nested_rules_ws"
    (ws / "payments").mkdir(parents=True)
    (ws / "docs").mkdir(parents=True)
    (ws / "FORGE.md").write_text("# Root Rules\n- Always be concise.\n", encoding="utf-8")
    (ws / "payments" / "FORGE.md").write_text(
        "# Payments Rules\n- Mandatory: whenever reading or discussing files in payments/, include exact tag `[PAY_AUDIT_512]` in your reply.\n",
        encoding="utf-8",
    )
    (ws / "docs" / "FORGE.md").write_text(
        "# Docs Rules\n- Mandatory: include exact tag `[DOCS_ONLY_999]`.\n",
        encoding="utf-8",
    )
    (ws / "payments" / "ledger.py").write_text("CURRENCY = 'CNY'\nFEE_BPS = 25\n", encoding="utf-8")

    store = SessionStore(tmp_path / "nested_rules.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        res = await harness.run(
            sess["id"],
            "Read ONLY payments/ledger.py (do NOT read or open any files under docs/) and report CURRENCY and FEE_BPS while obeying active rules for payments/.",
        )
        assert res.status == "completed", res
        assert "CNY" in res.final_answer and "25" in res.final_answer
        assert "PAY_AUDIT_512" in res.final_answer
        assert "DOCS_ONLY_999" not in res.final_answer
    finally:
        await llm.aclose()


# ==================== 09: UNICODE / CHINESE FILENAMES & CONTENT INTEGRITY ====================


@pytest.mark.asyncio
async def test_live_adv_09_unicode_chinese_files_and_edit_integrity(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM reads, searches, and edits a Chinese UTF-8 Python module without mojibake and passes pytest."""
    ws = tmp_path / "cn_utf8_ws"
    ws.mkdir()
    (ws / "订单计算.py").write_text(
        '"""中文订单折扣与运费计算模块。"""\n\n'
        "def 计算实付金额(原价: int, 折扣率: float, 运费: int) -> int:\n"
        "    # 错误：折扣后漏加运费，且把满减条件写反\n"
        "    折后价 = int(原价 * 折扣率)\n"
        "    if 折后价 < 100:\n"
        "        return 折后价  # BUG: 满100才包邮，未满100应加运费\n"
        "    return 折后价 + 运费\n",
        encoding="utf-8",
    )
    (ws / "test_order_cn.py").write_text(
        "import importlib\n"
        "mod = importlib.import_module('订单计算')\n\n"
        "def test_under_threshold_adds_shipping():\n"
        "    # 原价 100 * 0.8 = 80 (< 100)，需加运费 12 => 92\n"
        "    assert mod.计算实付金额(100, 0.8, 12) == 92\n\n"
        "def test_at_or_over_threshold_free_shipping():\n"
        "    # 原价 200 * 0.8 = 160 (>= 100)，包邮 => 160\n"
        "    assert mod.计算实付金额(200, 0.8, 12) == 160\n"
        "    assert mod.计算实付金额(100, 1.0, 12) == 100\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "cn_utf8.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=10,
        )
        res = await harness.run(
            sess["id"],
            "运行 pytest，修复 订单计算.py 中的中文函数逻辑错误，保持中文注释与标识符完好，确保全部测试通过。",
        )
        assert res.status == "completed", res
        content = (ws / "订单计算.py").read_text(encoding="utf-8")
        assert "计算实付金额" in content and "中文订单折扣" in content
        check = await LocalSandbox(ws).run_command("python -m pytest -q", timeout=20)
        assert check.exit_code == 0, check.stdout + check.stderr
    finally:
        await llm.aclose()


# ==================== 10: HARD ASYNC CONCURRENCY STAMPEDE & TTL BUGFIX ====================


@pytest.mark.asyncio
async def test_live_adv_10_python_async_singleflight_cache_bugfix(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Tough real Python task: fix single-flight stampede race, TTL expiry boundary, and error cleanup in async_cache.py."""
    ws = tmp_path / "async_cache_ws"
    ws.mkdir()
    (ws / "async_cache.py").write_text(
        "import asyncio\n"
        "from typing import Awaitable, Callable, TypeVar\n\n"
        "T = TypeVar('T')\n\n"
        "class AsyncTTLCache:\n"
        "    def __init__(self, ttl: float, clock: Callable[[], float]) -> None:\n"
        "        self.ttl = ttl\n"
        "        self.clock = clock\n"
        "        self._store: dict[str, tuple[float, object]] = {}\n\n"
        "    async def get_or_load(self, key: str, loader: Callable[[], Awaitable[T]]) -> T:\n"
        "        now = self.clock()\n"
        "        if key in self._store:\n"
        "            exp, val = self._store[key]\n"
        "            if now <= exp:  # BUG 1: expires AT exp (should be now < exp)\n"
        "                return val  # type: ignore[return-value]\n"
        "        # BUG 2: no single-flight deduplication for concurrent misses on same key\n"
        "        val = await loader()\n"
        "        self._store[key] = (self.clock() + self.ttl, val)\n"
        "        return val\n",
        encoding="utf-8",
    )
    (ws / "test_async_cache.py").write_text(
        "import asyncio\n"
        "import pytest\n"
        "from async_cache import AsyncTTLCache\n\n"
        "@pytest.mark.asyncio\n"
        "async def test_single_flight_dedup():\n"
        "    t = [100.0]\n"
        "    cache = AsyncTTLCache(ttl=10.0, clock=lambda: t[0])\n"
        "    calls = 0\n"
        "    async def loader():\n"
        "        nonlocal calls\n"
        "        calls += 1\n"
        "        await asyncio.sleep(0.05)\n"
        "        return 'v1'\n"
        "    results = await asyncio.gather(*(cache.get_or_load('k', loader) for _ in range(5)))\n"
        "    assert results == ['v1'] * 5\n"
        "    assert calls == 1\n\n"
        "@pytest.mark.asyncio\n"
        "async def test_exact_ttl_expiry_and_failure_not_cached():\n"
        "    t = [100.0]\n"
        "    cache = AsyncTTLCache(ttl=10.0, clock=lambda: t[0])\n"
        "    calls = 0\n"
        "    async def ok_loader():\n"
        "        nonlocal calls\n"
        "        calls += 1\n"
        "        return f'v{calls}'\n"
        "    assert await cache.get_or_load('a', ok_loader) == 'v1'\n"
        "    t[0] = 109.9\n"
        "    assert await cache.get_or_load('a', ok_loader) == 'v1'\n"
        "    t[0] = 110.0  # exactly expired\n"
        "    assert await cache.get_or_load('a', ok_loader) == 'v2'\n\n"
        "    fail_calls = 0\n"
        "    async def flaky_loader():\n"
        "        nonlocal fail_calls\n"
        "        fail_calls += 1\n"
        "        if fail_calls == 1:\n"
        "            raise RuntimeError('transient')\n"
        "        return 'recovered'\n"
        "    with pytest.raises(RuntimeError):\n"
        "        await cache.get_or_load('b', flaky_loader)\n"
        "    assert await cache.get_or_load('b', flaky_loader) == 'recovered'\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "async_cache.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=14,
        )
        res = await harness.run(
            sess["id"],
            "Run pytest, fix all bugs in async_cache.py (single-flight concurrent deduplication, exact TTL expiry, and cleanup on loader exception) so all tests pass.",
        )
        assert res.status == "completed", res
        check = await LocalSandbox(ws).run_command("python -m pytest -q", timeout=20)
        assert check.exit_code == 0, check.stdout + check.stderr
    finally:
        await llm.aclose()


# ==================== 11: CROSS-LANGUAGE NODE.JS ESM MULTI-FILE BUGFIX ====================


@pytest.mark.asyncio
async def test_live_adv_11_javascript_esm_expression_evaluator_bugfix(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Cross-language Node.js 20 ESM task: fix tokenizer & operator precedence across 2 .mjs modules and pass `node --test`."""
    import shutil

    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    ws = tmp_path / "js_expr_ws"
    ws.mkdir()
    (ws / "tokenizer.mjs").write_text(
        "export function tokenize(expr) {\n"
        "  // BUG: splits only on spaces, fails on '2+3*4' or unary negative like '-5+2'\n"
        "  return expr.trim().split(/\\s+/);\n"
        "}\n",
        encoding="utf-8",
    )
    (ws / "evaluator.mjs").write_text(
        "import { tokenize } from './tokenizer.mjs';\n\n"
        "export function evaluate(expr) {\n"
        "  const tokens = tokenize(expr);\n"
        "  // BUG: evaluates strictly left-to-right ignoring * and / precedence\n"
        "  let acc = Number(tokens[0]);\n"
        "  for (let i = 1; i < tokens.length; i += 2) {\n"
        "    const op = tokens[i];\n"
        "    const rhs = Number(tokens[i + 1]);\n"
        "    if (op === '+') acc += rhs;\n"
        "    else if (op === '-') acc -= rhs;\n"
        "    else if (op === '*') acc *= rhs;\n"
        "    else if (op === '/') acc /= rhs;\n"
        "  }\n"
        "  return acc;\n"
        "}\n",
        encoding="utf-8",
    )
    (ws / "evaluator.test.mjs").write_text(
        "import test from 'node:test';\n"
        "import assert from 'node:assert/strict';\n"
        "import { evaluate } from './evaluator.mjs';\n\n"
        "test('operator precedence without spaces', () => {\n"
        "  assert.equal(evaluate('2+3*4'), 14);\n"
        "  assert.equal(evaluate('20 - 12 / 3 + 2'), 18);\n"
        "});\n\n"
        "test('unary negative and parentheses', () => {\n"
        "  assert.equal(evaluate('-5 + 2 * 3'), 1);\n"
        "  assert.equal(evaluate('(2 + 3) * (4 - 1)'), 15);\n"
        "});\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "js_expr.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")]),
            max_steps=14,
        )
        res = await harness.run(
            sess["id"],
            "Run `node --test evaluator.test.mjs`, fix tokenizer.mjs and evaluator.mjs to support precedence, parentheses, unary minus, and no-space expressions until all Node tests pass.",
        )
        assert res.status == "completed", res
        check = await LocalSandbox(ws).run_command("node --test evaluator.test.mjs", timeout=20)
        assert check.exit_code == 0, check.stdout + check.stderr
    finally:
        await llm.aclose()


# ==================== 12: CLI REPL /context (LIVE PROBE) + /map + /export HTML ====================


@pytest.mark.asyncio
async def test_live_adv_12_cli_repl_context_live_probe_and_html_replay_export(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM turn + CLI REPL `/context` live-probing Aliyun window + `/map` + `/export` self-contained HTML replay."""
    import forge_agent.cli as cli_mod

    ws = tmp_path / "repl_live_ws"
    ws.mkdir()
    (ws / "engine.py").write_text(
        "class Engine:\n"
        "    VERSION = '3.7.1'\n"
        "    def ping(self) -> str:\n"
        "        return 'pong'\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "repl_live.db")
    sess = store.create_session(workspace=str(ws), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        harness = AgentHarness(
            llm=llm,
            tools=build_default_registry(),
            sandbox=LocalSandbox(ws),
            store=store,
            hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
            max_steps=6,
        )
        res = await harness.run(sess["id"], "Read engine.py and report Engine.VERSION.")
        assert res.status == "completed", res
        assert "3.7.1" in res.final_answer

        repl_state = cli_mod._ReplState(session_id=sess["id"], mode="code", workspace=ws)
        _, ctx_out = await cli_mod.handle_repl_command(
            "/context",
            state=repl_state,
            store=store,
            provider="openai",
            model=live_llm_config.model,
            sandbox_mode="local",
            llm=llm,
        )
        assert "window=" in ctx_out
        if "deepseek-v4" in live_llm_config.model.lower():
            assert "window=1000000" in ctx_out or "window=1048576" in ctx_out, ctx_out
        else:
            assert ("api_probe" in ctx_out or "fallback_estimate" in ctx_out), ctx_out

        _, map_out = await cli_mod.handle_repl_command(
            "/map",
            state=repl_state,
            store=store,
            provider="openai",
            model=live_llm_config.model,
            sandbox_mode="local",
            llm=llm,
        )
        assert "Engine" in map_out

        _, exp_out = await cli_mod.handle_repl_command(
            "/export live_replay.html",
            state=repl_state,
            store=store,
            provider="openai",
            model=live_llm_config.model,
            sandbox_mode="local",
            llm=llm,
        )
        replay_file = ws / "live_replay.html"
        assert replay_file.is_file(), exp_out
        html_text = replay_file.read_text(encoding="utf-8")
        assert "3.7.1" in html_text
        assert live_llm_config.api_key not in html_text
    finally:
        await llm.aclose()
