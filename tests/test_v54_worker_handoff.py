"""Deterministic W1-W4 regression suite for v0.54 Worker Handoff & Change Protection.

Verifies across mixed Git workspaces (staged + unstaged + untracked drafts):
- W1: Handoff baseline persistence (base_commit, changed paths, unified patch, verification)
- W2: Live conflict preview (clean, conflict + per-hunk, deleted, renamed, untracked collision)
      and selective file/hunk adoption
- W3: Pre-adopt undo snapshot, invalidation of old worktree verification, safe undo (guarding
      post-adopt user edits), and mandatory re-verification on the final main workspace
- W4: Adopt, reject, conflict, stale preview, undo, and retry in mixed workspaces with
      ZERO silent overwrites, ZERO accidental commits, ZERO duplicate billing, and 100%
      preservation of unselected files and Git staging index.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.post_hooks import CustomPostHook, PostHookStore, PostToolHookRunner
from forge_agent.core.verification import workspace_revision
from forge_agent.core.worker_handoff import (
    adopt_worker_handoff,
    capture_worker_handoff,
    enrich_handoff_current_acceptance,
    preview_worker_handoff,
    reject_worker_handoff,
    reverify_worker_handoff,
    undo_worker_handoff,
)
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.sandbox.worktree import create_worktree
from forge_agent.storage.store import SessionStore


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
        cwd=cwd,
        text=True,
        encoding="utf-8",
    ).strip()


def _init_repo(root: Path, initial_files: dict[str, str]) -> str:
    _git(root, "init")
    for rel, text in initial_files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "initial commit")
    return _git(root, "rev-parse", "HEAD")


def _make_stop_verifier(hook_db: Path, command: str) -> tuple[PostHookStore, PostToolHookRunner]:
    hook_store = PostHookStore(hook_db)
    hook_store.save(
        [
            CustomPostHook(
                id="stop_check",
                name="Stop verification",
                matcher="*",
                command=command,
                timeout=15,
                enabled=True,
                event="Stop",
            )
        ]
    )
    return hook_store, PostToolHookRunner(hook_store=hook_store)


# ---------------------------------------------------------------------------
# W1: WorkerSubagent saves baseline automatically & zero duplicate billing
# ---------------------------------------------------------------------------


async def test_w1_worker_subagent_saves_handoff_baseline_and_bills_once(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo, {"app.py": "VALUE = 1\n", "other.py": "KEEP = True\n"})

    cfg = Settings(forge_db_path=str(tmp_path / "forge.db"))
    store = SessionStore(cfg.resolved_db_path())
    sid = store.create_session(workspace=str(repo), model="gpt-4o")["id"]
    hook_store, verifier = _make_stop_verifier(
        tmp_path / "hooks.json",
        "python -c \"import app; assert app.VALUE == 2\"",
    )

    llm = AsyncMock()
    llm.model = "gpt-4o"
    llm.base_url = "https://api.openai.com/v1"
    llm.complete.side_effect = [
        # Parent delegates to worker in isolated worktree with verification
        LLMResponse(
            "",
            [
                ToolCall(
                    "p1",
                    "delegate_task",
                    {
                        "task": "Update VALUE to 2 in app.py",
                        "use_worktree": True,
                        "branch_name": "fix-val",
                        "require_verification": True,
                    },
                )
            ],
            prompt_tokens=200,
            completion_tokens=40,
            model="gpt-4o",
        ),
        # Worker edits app.py inside its isolated worktree
        LLMResponse(
            "",
            [ToolCall("w1", "edit_file", {"path": "app.py", "old_text": "VALUE = 1", "new_text": "VALUE = 2"})],
            prompt_tokens=500,
            completion_tokens=60,
            model="gpt-4o",
        ),
        # Worker reports done (triggers Stop hook on worktree!)
        LLMResponse("Updated app.py to VALUE = 2.", prompt_tokens=600, completion_tokens=30, model="gpt-4o"),
        # Parent final response
        LLMResponse("Worker completed in worktree and saved handoff.", prompt_tokens=300, completion_tokens=25, model="gpt-4o"),
    ]

    harness, _ = assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(repo),
        store=store,
        approvals=ApprovalManager(),
        require_approval_for_edits=False,
        enable_explorer=True,
        enable_worker_subagent=True,
        adaptive_file_threshold=0,
        post_hook_store=hook_store,
        use_user_permissions=False,
        use_user_post_hooks=True,
        use_personal_context=False,
    )
    # Parent stop gate runs against main workspace only if enabled; disable parent stop gate here
    # so we test worker-side verification + handoff capture cleanly without mutating main yet.
    harness.post_hooks = PostToolHookRunner(hook_store=None)
    res = await harness.run(sid, "Delegate update to worktree")
    assert res.status == "completed"

    # Main workspace MUST remain completely untouched before explicit adoption!
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"

    # W1 handoff baseline saved automatically in SQLite
    handoffs = store.list_worker_handoffs(sid)
    assert len(handoffs) == 1
    hoff = handoffs[0]
    assert hoff["base_commit"] == base_sha
    assert hoff["changed_paths"] == ["app.py"]
    assert hoff["worker_status"] == "verified"
    assert hoff["worker_verification"] and hoff["worker_verification"][0]["passed"] is True
    assert "-VALUE = 1" in hoff["patch_text"] and "+VALUE = 2" in hoff["patch_text"]
    assert hoff["status"] == "pending"
    assert hoff["acceptance_status"] == "stale"

    # Billing snapshot before handoff preview/adopt/undo/reverify (exact 4 LLM calls: 200+40 + 500+60 + 600+30 + 300+25 = 1755)
    usage_before = store.get_global_usage_summary()
    assert usage_before["total_tokens"] == 1755
    assert usage_before["llm_calls"] == 4

    # Adopt + reverify in main workspace incurs ZERO duplicate LLM billing
    preview = await preview_worker_handoff(repo, hoff)
    assert preview["counts"]["clean"] == 1
    adopted = await adopt_worker_handoff(
        store=store,
        main_workspace=repo,
        handoff_id=hoff["id"],
        preview_id=preview["preview_id"],
        selected_paths=["app.py"],
        sandbox=LocalSandbox(repo),
        verifier=verifier,
    )
    assert adopted["acceptance_status"] == "verified"
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 2\n"
    assert store.get_global_usage_summary() == usage_before


# ---------------------------------------------------------------------------
# W2: Conflict preview distinguishes clean / conflict / deleted / renamed / hunks
# ---------------------------------------------------------------------------


async def test_w2_conflict_preview_all_states_and_selective_hunk_adoption(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    shared_lines = [f"line_{i} = {i}" for i in range(1, 25)]
    base_sha = _init_repo(
        repo,
        {
            "clean.py": "A = 1\n",
            "shared.py": "\n".join(shared_lines) + "\n",
            "to_delete.py": "DEL = 1\n",
            "to_rename_git.py": "REN_GIT = 1\n",
            "to_rename_fs.py": "REN_FS = 1\n",
        },
    )
    store = SessionStore(tmp_path / "w2.db")
    sid = store.create_session(workspace=str(repo))["id"]

    # Worker runs in isolated worktree starting from base_sha
    wt = await create_worktree(repo, "w2-worker")
    wt_root = Path(wt.path)
    (wt_root / "clean.py").write_text("A = 2\n", encoding="utf-8")
    # Worker edits BOTH line_2 (top hunk) and line_22 (bottom hunk) in shared.py
    worker_shared = list(shared_lines)
    worker_shared[1] = "line_2 = 200  # worker top"
    worker_shared[21] = "line_22 = 2200  # worker bottom"
    (wt_root / "shared.py").write_text("\n".join(worker_shared) + "\n", encoding="utf-8")
    (wt_root / "to_delete.py").write_text("DEL = 2\n", encoding="utf-8")
    (wt_root / "to_rename_git.py").write_text("REN_GIT = 2\n", encoding="utf-8")
    (wt_root / "to_rename_fs.py").write_text("REN_FS = 2\n", encoding="utf-8")
    (wt_root / "draft_clash.txt").write_text("worker draft\n", encoding="utf-8")

    hoff = await capture_worker_handoff(
        store=store,
        session_id=sid,
        run_id="r1",
        subagent_id="wrk_w2",
        main_workspace=repo,
        worktree_path=wt_root,
        worktree_branch=wt.branch,
        base_commit=base_sha,
        worker_status="reported",
    )

    # Meanwhile, user modifies main workspace in overlapping & structural ways:
    # 1. Edit ONLY top region of shared.py (overlaps hunk 0, does NOT overlap hunk 1!)
    user_shared = list(shared_lines)
    user_shared[1] = "line_2 = 999  # user edit"
    (repo / "shared.py").write_text("\n".join(user_shared) + "\n", encoding="utf-8")
    # 2. Delete to_delete.py
    (repo / "to_delete.py").unlink()
    # 3. Git rename to_rename_git.py -> renamed_git.py
    _git(repo, "mv", "to_rename_git.py", "renamed_git.py")
    # 4. Plain filesystem rename to_rename_fs.py -> renamed_fs.py (untracked!)
    (repo / "to_rename_fs.py").rename(repo / "renamed_fs.py")
    # 5. Create conflicting untracked draft at draft_clash.txt
    (repo / "draft_clash.txt").write_text("my personal untracked draft\n", encoding="utf-8")

    preview = await preview_worker_handoff(repo, hoff)
    by_path = {f["path"]: f for f in preview["files"]}

    assert by_path["clean.py"]["status"] == "clean" and by_path["clean.py"]["can_adopt_file"] is True
    assert by_path["to_delete.py"]["status"] == "deleted" and by_path["to_delete.py"]["can_adopt_file"] is False
    assert by_path["to_rename_git.py"]["status"] == "renamed"
    assert by_path["to_rename_git.py"]["renamed_to"] == "renamed_git.py"
    assert by_path["to_rename_fs.py"]["status"] == "renamed"
    assert by_path["to_rename_fs.py"]["renamed_to"] == "renamed_fs.py"
    assert by_path["draft_clash.txt"]["status"] == "conflict"
    assert by_path["draft_clash.txt"]["main_git_status"] == "untracked"

    # shared.py is file-level conflict, with hunk 0 = conflict and hunk 1 = clean!
    assert by_path["shared.py"]["status"] == "conflict"
    assert by_path["shared.py"]["can_adopt_file"] is False
    hunk_statuses = {h["index"]: h["status"] for h in by_path["shared.py"]["hunks"]}
    assert hunk_statuses == {0: "conflict", 1: "clean"}
    assert by_path["shared.py"]["adoptable_hunks"] == [1]

    # Attempting to adopt whole conflict/deleted/renamed files or conflicting hunk 0 MUST fail!
    for bad_path in ("shared.py", "to_delete.py", "to_rename_git.py", "draft_clash.txt"):
        with pytest.raises(ValueError):
            await adopt_worker_handoff(
                store=store, main_workspace=repo, handoff_id=hoff["id"],
                preview_id=preview["preview_id"], selected_paths=[bad_path], run_verification=False,
            )
    with pytest.raises(ValueError):
        await adopt_worker_handoff(
            store=store, main_workspace=repo, handoff_id=hoff["id"],
            preview_id=preview["preview_id"], selected_hunks={"shared.py": [0]}, run_verification=False,
        )

    # Zero silent overwrites after rejected attempts!
    assert (repo / "draft_clash.txt").read_text(encoding="utf-8") == "my personal untracked draft\n"
    assert not (repo / "to_delete.py").exists()

    # Now selectively adopt clean.py (whole file) + ONLY clean hunk #1 of shared.py!
    res = await adopt_worker_handoff(
        store=store,
        main_workspace=repo,
        handoff_id=hoff["id"],
        preview_id=preview["preview_id"],
        selected_paths=["clean.py"],
        selected_hunks={"shared.py": [1]},
        run_verification=False,
    )
    assert res["adopted_paths"] == ["clean.py", "shared.py"]
    assert (repo / "clean.py").read_text(encoding="utf-8") == "A = 2\n"
    merged_shared = (repo / "shared.py").read_text(encoding="utf-8")
    assert "line_2 = 999  # user edit" in merged_shared  # User edit preserved!
    assert "line_22 = 2200  # worker bottom" in merged_shared  # Selected clean hunk applied!
    assert (repo / "draft_clash.txt").read_text(encoding="utf-8") == "my personal untracked draft\n"


# ---------------------------------------------------------------------------
# W3: Undo snapshot, stale old verification, post-adopt edit protection & reverify
# ---------------------------------------------------------------------------


async def test_w3_adopt_invalidates_old_verification_reverifies_final_and_guards_undo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo, {"calc.py": "X = 1\n", "policy.py": "LIMIT = 10\n"})
    store = SessionStore(tmp_path / "w3.db")
    sid = store.create_session(workspace=str(repo))["id"]

    # Check requires calc.X + policy.LIMIT == 12
    _, verifier = _make_stop_verifier(
        tmp_path / "hooks_w3.json",
        "python -c \"import calc, policy; assert calc.X + policy.LIMIT == 12\"",
    )

    wt = await create_worktree(repo, "w3-worker")
    wt_root = Path(wt.path)
    (wt_root / "calc.py").write_text("X = 2\n", encoding="utf-8")
    wt_checks = await verifier.run_stop_hooks(workspace_root=wt_root, sandbox=LocalSandbox(wt_root))
    assert wt_checks and wt_checks[0].passed is True

    hoff = await capture_worker_handoff(
        store=store,
        session_id=sid,
        run_id="r_w3",
        subagent_id="wrk_w3",
        main_workspace=repo,
        worktree_path=wt_root,
        worktree_branch=wt.branch,
        base_commit=base_sha,
        worker_status="verified",
        worker_verification=[c.to_dict() for c in wt_checks],
    )

    # User simultaneously changed policy.py in main workspace so 2 + 20 != 12!
    (repo / "policy.py").write_text("LIMIT = 20\n", encoding="utf-8")

    # Adopt calc.py -> old worktree verification MUST expire & final workspace re-verification MUST FAIL!
    prev = await preview_worker_handoff(repo, hoff)
    adopted = await adopt_worker_handoff(
        store=store,
        main_workspace=repo,
        handoff_id=hoff["id"],
        preview_id=prev["preview_id"],
        selected_paths=["calc.py"],
        sandbox=LocalSandbox(repo),
        verifier=verifier,
        run_verification=True,
    )
    assert adopted["worker_verification_stale"] is True
    assert adopted["undo_snapshot_id"] != ""
    assert adopted["acceptance_status"] == "failed"  # Final workspace fails even though worktree passed!

    # User fixes policy.py to LIMIT = 10 and re-verifies -> now passes & binds to current revision
    (repo / "policy.py").write_text("LIMIT = 10\n", encoding="utf-8")
    rev_res = await reverify_worker_handoff(
        store=store, main_workspace=repo, handoff_id=hoff["id"],
        sandbox=LocalSandbox(repo), verifier=verifier,
    )
    assert rev_res["acceptance_status"] == "verified"
    assert rev_res["final_revision"] == await workspace_revision(repo)

    live_ok = await enrich_handoff_current_acceptance(repo, rev_res["handoff"])
    assert live_ok["current_acceptance"] == "verified"

    # Any subsequent edit in main workspace immediately marks current_acceptance as stale!
    (repo / "policy.py").write_text("LIMIT = 99\n", encoding="utf-8")
    live_stale = await enrich_handoff_current_acceptance(repo, rev_res["handoff"])
    assert live_stale["current_acceptance"] == "stale"

    # Undo guard: if user edits the adopted file calc.py AFTER adoption, undo refuses to clobber!
    (repo / "calc.py").write_text("X = 777  # user post-adopt edit\n", encoding="utf-8")
    with pytest.raises(ValueError, match="再次修改"):
        await undo_worker_handoff(store=store, main_workspace=repo, handoff_id=hoff["id"])
    assert "777" in (repo / "calc.py").read_text(encoding="utf-8")

    # Restoring post-adopt content allows clean undo without touching policy.py
    (repo / "calc.py").write_text("X = 2\n", encoding="utf-8")
    undone = await undo_worker_handoff(store=store, main_workspace=repo, handoff_id=hoff["id"])
    assert undone["restored_paths"] == ["calc.py"]
    assert (repo / "calc.py").read_text(encoding="utf-8") == "X = 1\n"
    assert (repo / "policy.py").read_text(encoding="utf-8") == "LIMIT = 99\n"


# ---------------------------------------------------------------------------
# W4: Mixed workspace (staged + unstaged + untracked) — adopt, reject, conflict, undo, retry via API
# ---------------------------------------------------------------------------


async def test_w4_mixed_workspace_full_matrix_via_api(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(
        repo,
        {
            "staged.py": "STAGED = 0\n",
            "unstaged.py": "UNSTAGED = 0\n",
            "feature.py": "FEAT = 1\n",
            "helper.py": "HELP = 1\n",
            "overlap.py": "OVER = 1\n",
        },
    )

    cfg = Settings(forge_db_path=str(tmp_path / "w4.db"))
    # Configure a real Stop hook at the data dir hooks.json used by create_app(cfg)
    PostHookStore(cfg.resolved_db_path().parent / "hooks.json").save(
        [
            CustomPostHook(
                id="stop_feat",
                name="Check feature",
                matcher="*",
                command="python -c \"import feature; assert feature.FEAT >= 2\"",
                timeout=15,
                enabled=True,
                event="Stop",
            )
        ]
    )
    app = create_app(cfg)
    store: SessionStore = app.state.store
    sid = store.create_session(workspace=str(repo), model="gpt-4o")["id"]
    # Seed 1 LLM trace so we can verify ZERO duplicate billing across the entire handoff matrix!
    store.add_trace(
        sid, "run_w4", 1, "llm", "gpt-4o", "ok",
        prompt_tokens=1000, completion_tokens=100,
        metadata={"model": "gpt-4o", "cached_tokens": 0, "cost_usd": 0.0035},
    )
    baseline_usage = store.get_global_usage_summary()

    # Worker 1 runs in worktree off base_sha and edits feature.py, helper.py, overlap.py
    wt1 = await create_worktree(repo, "w4-try1")
    wt1_root = Path(wt1.path)
    (wt1_root / "feature.py").write_text("FEAT = 2\n", encoding="utf-8")
    (wt1_root / "helper.py").write_text("HELP = 2\n", encoding="utf-8")
    (wt1_root / "overlap.py").write_text("OVER = 2\n", encoding="utf-8")

    hoff1 = await capture_worker_handoff(
        store=store,
        session_id=sid,
        run_id="run_w4",
        subagent_id="wrk_1",
        main_workspace=repo,
        worktree_path=wt1_root,
        worktree_branch=wt1.branch,
        base_commit=base_sha,
        worker_status="verified",
        worker_verification=[{"hook_id": "stop_feat", "passed": True}],
    )

    # Create a true MIXED main workspace: staged + unstaged + untracked draft!
    (repo / "staged.py").write_text("STAGED = 100\n", encoding="utf-8")
    _git(repo, "add", "staged.py")
    (repo / "unstaged.py").write_text("UNSTAGED = 200\n", encoding="utf-8")
    (repo / "my_draft.md").write_text("keep my draft intact\n", encoding="utf-8")
    (repo / "overlap.py").write_text("OVER = 999  # user edit\n", encoding="utf-8")

    def _assert_mixed_state_preserved():
        assert _git(repo, "rev-parse", "HEAD") == base_sha  # ZERO accidental commits!
        assert _git(repo, "diff", "--cached", "--name-only") == "staged.py"  # Staged index intact!
        assert (repo / "staged.py").read_text(encoding="utf-8") == "STAGED = 100\n"
        assert (repo / "unstaged.py").read_text(encoding="utf-8") == "UNSTAGED = 200\n"
        assert (repo / "my_draft.md").read_text(encoding="utf-8") == "keep my draft intact\n"
        assert (repo / "overlap.py").read_text(encoding="utf-8") == "OVER = 999  # user edit\n"

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # 1. Session detail & handoffs listing include handoff1
        sess_data = client.get(f"/api/sessions/{sid}").json()
        assert len(sess_data["handoffs"]) == 1 and sess_data["handoffs"][0]["id"] == hoff1["id"]

        # 2. Preview shows clean (feature.py, helper.py) and conflict (overlap.py)
        prev = client.get(f"/api/sessions/{sid}/handoffs/{hoff1['id']}/preview").json()
        p_map = {f["path"]: f for f in prev["files"]}
        assert p_map["feature.py"]["status"] == "clean"
        assert p_map["helper.py"]["status"] == "clean"
        assert p_map["overlap.py"]["status"] == "conflict"

        # 3. Conflict rejection: trying to adopt overlap.py returns 409 and never overwrites
        r_conf = client.post(
            f"/api/sessions/{sid}/handoffs/{hoff1['id']}/adopt",
            json={"preview_id": prev["preview_id"], "paths": ["overlap.py"]},
        )
        assert r_conf.status_code == 409
        _assert_mixed_state_preserved()

        # 4. Stale preview rejection: modify untracked draft after preview -> old preview_id returns 409
        (repo / "my_draft.md").write_text("updated draft\n", encoding="utf-8")
        r_stale = client.post(
            f"/api/sessions/{sid}/handoffs/{hoff1['id']}/adopt",
            json={"preview_id": prev["preview_id"], "paths": ["feature.py"]},
        )
        assert r_stale.status_code == 409
        (repo / "my_draft.md").write_text("keep my draft intact\n", encoding="utf-8")

        # 5. Selective ADOPT of ONLY feature.py (leave helper.py unselected!) + automatic final reverify
        prev2 = client.get(f"/api/sessions/{sid}/handoffs/{hoff1['id']}/preview").json()
        r_adopt = client.post(
            f"/api/sessions/{sid}/handoffs/{hoff1['id']}/adopt",
            json={"preview_id": prev2["preview_id"], "paths": ["feature.py"], "run_verification": True},
        )
        assert r_adopt.status_code == 200, r_adopt.text
        adopt_body = r_adopt.json()
        assert adopt_body["adopted_paths"] == ["feature.py"]
        assert adopt_body["worker_verification_stale"] is True
        assert adopt_body["acceptance_status"] == "verified"
        assert adopt_body["undo_snapshot_id"]
        assert (repo / "feature.py").read_text(encoding="utf-8") == "FEAT = 2\n"
        assert (repo / "helper.py").read_text(encoding="utf-8") == "HELP = 1\n"  # Unselected file untouched!
        _assert_mixed_state_preserved()

        # 6. UNDO adoption -> restores feature.py, keeps mixed workspace & Git staging intact!
        r_undo = client.post(f"/api/sessions/{sid}/handoffs/{hoff1['id']}/undo")
        assert r_undo.status_code == 200, r_undo.text
        assert (repo / "feature.py").read_text(encoding="utf-8") == "FEAT = 1\n"
        assert (repo / "helper.py").read_text(encoding="utf-8") == "HELP = 1\n"
        assert r_undo.json()["handoff"]["status"] == "undone"
        assert r_undo.json()["handoff"]["current_acceptance"] == "stale"
        _assert_mixed_state_preserved()

        # 7. REJECT handoff1 -> status becomes rejected, workspace & Git index untouched!
        r_rej = client.post(f"/api/sessions/{sid}/handoffs/{hoff1['id']}/reject")
        assert r_rej.status_code == 200
        assert r_rej.json()["handoff"]["status"] == "rejected"
        _assert_mixed_state_preserved()

        # 8. RETRY: spin up fresh Worker 2 linked via retry_of=hoff1["id"], adopt & reverify cleanly!
        wt2 = await create_worktree(repo, "w4-try2")
        wt2_root = Path(wt2.path)
        (wt2_root / "feature.py").write_text("FEAT = 3\n", encoding="utf-8")
        hoff2 = await capture_worker_handoff(
            store=store,
            session_id=sid,
            run_id="run_w4_retry",
            subagent_id="wrk_2",
            main_workspace=repo,
            worktree_path=wt2_root,
            worktree_branch=wt2.branch,
            base_commit=wt2.base_commit,
            worker_status="reported",
            retry_of=hoff1["id"],
        )
        assert hoff2["retry_of"] == hoff1["id"]
        prev3 = client.get(f"/api/sessions/{sid}/handoffs/{hoff2['id']}/preview").json()
        r_adopt2 = client.post(
            f"/api/sessions/{sid}/handoffs/{hoff2['id']}/adopt",
            json={"preview_id": prev3["preview_id"], "paths": ["feature.py"], "run_verification": False},
        )
        assert r_adopt2.status_code == 200
        assert r_adopt2.json()["acceptance_status"] == "stale"  # Not yet verified on final workspace!

        r_rev = client.post(f"/api/sessions/{sid}/handoffs/{hoff2['id']}/reverify")
        assert r_rev.status_code == 200
        assert r_rev.json()["acceptance_status"] == "verified"
        assert r_rev.json()["handoff"]["current_acceptance"] == "verified"
        assert (repo / "feature.py").read_text(encoding="utf-8") == "FEAT = 3\n"
        _assert_mixed_state_preserved()

    # ZERO duplicate billing across ALL preview / adopt / undo / reject / retry / reverify calls!
    assert store.get_global_usage_summary() == baseline_usage
