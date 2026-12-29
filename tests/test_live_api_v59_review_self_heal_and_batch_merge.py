"""v0.59 Real Cloud API E2E Tests: Review-Driven Self-Heal & Atomic Batch Worker Merge (`pytest -m live`).

Uses 100% real cloud LLM calls against the Aliyun Qianwen OpenAI-compatible gateway
(`deepseek-v4.1-flash-1214` in `.env`) — zero offline mocks:
1. `ReviewSelfHealPipeline` catches a real authorization + divide-by-zero bug in Round 1 (`request_changes`),
   dispatches a bounded Worker fix + pytest verification, and converges to `approve` (`blocking_count == 0`).
2. Two parallel isolated Git Worktree workers fix two non-overlapping modules; `batch_adopt_worker_handoffs`
   lands all changes atomically with ONE batch Shadow Git snapshot, zero mutation of untracked drafts, and
   EXACTLY ONE unified Stop verification pass (`verified`).
3. Two parallel isolated Git Worktree workers touch the same `shared.py`; `batch_adopt_worker_handoffs`
   blocks deterministically with `BatchHandoffConflictError` (`ValueError`) leaving `shared.py` byte-identical.
4. FastAPI `POST /api/sessions/{sid}/review-and-fix` and `POST /api/sessions/{sid}/handoffs/batch-adopt`
   end-to-end (including HTTP 409 conflict matrix on overlapping handoffs).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.delivery_pipeline import ReviewSelfHealPipeline
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.orchestrator import ParallelWorkerOrchestrator, ParallelWorkerTask
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.worker_handoff import (
    BatchHandoffConflictError,
    batch_adopt_worker_handoffs,
)
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    assert "api.deepseek.com" not in live_cfg.base_url.lower(), "Must not call DeepSeek official API"
    assert live_cfg.api_key.strip(), "Cloud API key is required"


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
    subprocess.run(["git", "config", "user.email", "v59@forge.local"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeV59"], cwd=str(repo), check=True, capture_output=True)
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


@pytest.mark.asyncio
async def test_live_v59_01_review_self_heal_fixes_security_bug_to_approve(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Round 1 review blocks auth/div-by-zero bugs; bounded Worker heals & passes pytest; Round 2 approves."""
    _guard_target(live_llm_config)
    repo = tmp_path / "ledger_repo"
    _init_git_repo(
        repo,
        {
            "ledger.py": (
                "def split_amount(total_cents: int, count: int) -> tuple[int, int]:\n"
                "    raise NotImplementedError\n\n"
                "def approve_payout(actor_role: str, amount_cents: int) -> dict:\n"
                "    raise NotImplementedError\n"
            ),
            "test_ledger.py": (
                "import pytest\n"
                "from ledger import approve_payout, split_amount\n\n"
                "def test_split_amount_valid():\n"
                "    assert split_amount(100, 3) == (33, 1)\n"
                "    assert split_amount(0, 2) == (0, 0)\n\n"
                "def test_split_amount_invalid_inputs():\n"
                "    with pytest.raises(ValueError):\n"
                "        split_amount(100, 0)\n"
                "    with pytest.raises(ValueError):\n"
                "        split_amount(100, -2)\n"
                "    with pytest.raises(ValueError):\n"
                "        split_amount(-10, 2)\n\n"
                "def test_approve_payout_authorization_and_bounds():\n"
                "    assert approve_payout('admin', 500) == {'approved': True, 'amount_cents': 500}\n"
                "    with pytest.raises(PermissionError):\n"
                "        approve_payout('guest', 500)\n"
                "    with pytest.raises(ValueError):\n"
                "        approve_payout('admin', 0)\n"
                "    with pytest.raises(ValueError):\n"
                "        approve_payout('admin', -50)\n"
            ),
        },
    )

    # Introduce uncommitted buggy diff: division by zero + missing admin authorization + allows negative amounts.
    (repo / "ledger.py").write_text(
        "def split_amount(total_cents: int, count: int) -> tuple[int, int]:\n"
        "    # BUG: no check for count <= 0 (ZeroDivisionError) or negative total_cents\n"
        "    return total_cents // count, total_cents % count\n\n"
        "def approve_payout(actor_role: str, amount_cents: int) -> dict:\n"
        "    # BUG: allows any role (missing admin authorization check) and non-positive amounts\n"
        "    return {'approved': True, 'amount_cents': amount_cents}\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "v59_01.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        pipeline = ReviewSelfHealPipeline(
            llm=llm,
            sandbox=LocalSandbox(repo),
            store=store,
            review_max_steps=6,
            worker_max_steps=10,
        )
        report = await pipeline.run(
            workspace_root=repo,
            instructions=(
                "Verify ledger.py matches test_ledger.py: split_amount must reject non-positive count or "
                "negative total_cents with ValueError (and handle integer inputs cleanly), and approve_payout "
                "must raise PermissionError unless actor_role == 'admin' and raise ValueError unless "
                "amount_cents > 0."
            ),
            focus_paths=["ledger.py", "test_ledger.py"],
            max_fix_rounds=2,
            verify_cmd=f'"{sys.executable}" -m pytest -q',
            session_id=sess["id"],
        )
        assert report.initial_verdict == "request_changes", report.to_dict()
        assert report.rounds[0].blocking_count >= 1, report.to_dict()
        assert len(report.rounds) >= 2, report.to_dict()
        assert report.converged is True, report.to_dict()
        assert report.final_verdict == "approve", report.to_dict()
        assert report.final_blocking_count == 0, report.to_dict()
        assert report.rounds[-1].diff_hash != report.rounds[0].diff_hash
        assert report.total_tokens > 0

        p = _run_pytest(repo)
        assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"

        persisted = store.list_code_reviews(sess["id"])
        assert len(persisted) >= 2
        pipe_traces = [
            t for t in store.get_traces(sess["id"]) if t["kind"] == "pipeline" and t["name"] == "review_self_heal"
        ]
        assert pipe_traces and pipe_traces[0]["metadata"]["converged"] is True
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v59_02_parallel_workers_batch_adopt_atomic_single_verify(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Two parallel Worktree workers fix disjoint modules -> atomic batch adopt + ONE unified Stop verify."""
    _guard_target(live_llm_config)
    repo = tmp_path / "batch_clean_repo"
    _init_git_repo(
        repo,
        {
            "math_ops.py": (
                "def safe_divide(a: float, b: float) -> float:\n"
                "    # BUG: crashes on zero divisor instead of raising ValueError\n"
                "    return a / b\n"
            ),
            "text_ops.py": (
                "def slugify(text: str) -> str:\n"
                "    # BUG: fails to lowercase or collapse whitespace to single hyphens\n"
                "    return text.strip()\n"
            ),
            "test_all.py": (
                "import pytest\n"
                "from math_ops import safe_divide\n"
                "from text_ops import slugify\n\n"
                "def test_safe_divide():\n"
                "    assert safe_divide(10, 2) == 5.0\n"
                "    with pytest.raises(ValueError):\n"
                "        safe_divide(10, 0)\n\n"
                "def test_slugify():\n"
                "    assert slugify('  Hello   World  ') == 'hello-world'\n"
                "    assert slugify('Forge Agent') == 'forge-agent'\n"
            ),
        },
    )

    # Untracked user draft in main workspace must survive untouched!
    draft_path = repo / "user_draft.md"
    draft_content = "# Local scratchpad\nDo not touch this untracked user note.\n"
    draft_path.write_text(draft_content, encoding="utf-8")

    # Configure a real Stop verification hook that ALSO counts exact invocation count!
    counter_file = tmp_path / "stop_hook_runs.txt"
    hook_store = PostHookStore(tmp_path / "post_hooks.json")
    hook_cmd = (
        f'"{sys.executable}" -c '
        f'"from pathlib import Path; import subprocess, sys; '
        f"p = Path(r'{counter_file}'); "
        f"p.write_text((p.read_text() if p.exists() else '') + '1\\n', encoding='utf-8'); "
        f"raise SystemExit(subprocess.run([sys.executable, '-m', 'pytest', '-q']).returncode)\""
    )
    hook_store.add_hook(
        name="stop_pytest_once",
        command=hook_cmd,
        event="Stop",
        timeout=60,
    )
    verifier = PostToolHookRunner(hook_store)

    store = SessionStore(tmp_path / "v59_02.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        orch = ParallelWorkerOrchestrator(
            llm=llm,
            sandbox=LocalSandbox(repo),
            store=store,
            max_concurrency=2,
            max_steps=12,
        )
        orch_rep = await orch.run_batch(
            tasks=[
                ParallelWorkerTask(
                    id="fix_math",
                    task=(
                        "Edit ONLY math_ops.py so safe_divide(a, b) raises ValueError when b == 0, "
                        "otherwise returns a / b. Do not touch text_ops.py or test_all.py."
                    ),
                    focus_paths=["math_ops.py"],
                ),
                ParallelWorkerTask(
                    id="fix_text",
                    task=(
                        "Edit ONLY text_ops.py so slugify(text) strips, lowercases, and joins whitespace-"
                        "separated words with single hyphens '-'. Do not touch math_ops.py or test_all.py."
                    ),
                    focus_paths=["text_ops.py"],
                ),
            ],
            session_id=sess["id"],
            run_id="run_v59_02",
            auto_review=False,
        )
        assert orch_rep.all_succeeded, orch_rep.to_dict()
        assert orch_rep.overlapping_paths == {}, orch_rep.overlapping_paths
        handoff_ids = [o.handoff_id for o in orch_rep.outcomes if o.handoff_id]
        assert len(handoff_ids) == 2, orch_rep.to_dict()

        batch_res = await batch_adopt_worker_handoffs(
            store=store,
            main_workspace=repo,
            handoff_ids=handoff_ids,
            sandbox=LocalSandbox(repo),
            verifier=verifier,
            run_verification=True,
            expected_session_id=sess["id"],
        )
        assert set(batch_res["adopted_paths"]) >= {"math_ops.py", "text_ops.py"}
        assert batch_res["batch_snapshot_id"], batch_res
        assert batch_res["acceptance_status"] == "verified", batch_res
        assert batch_res["verification_runs"] == 1
        assert len(counter_file.read_text(encoding="utf-8").splitlines()) == 1, "Stop hook must run ONCE for batch"
        assert draft_path.read_text(encoding="utf-8") == draft_content

        # Both handoff rows share adopted status & unified verified revision
        for hid in handoff_ids:
            row = store.get_worker_handoff(hid)
            assert row is not None and row["status"] == "adopted"
            assert row["acceptance_status"] == "verified"
            assert row["final_revision"] == batch_res["final_revision"]

        p = _run_pytest(repo)
        assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v59_03_batch_adopt_blocks_overlapping_handoffs_409(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Two parallel workers edit `shared.py` -> batch_adopt blocks with BatchHandoffConflictError; 0 bytes touched."""
    _guard_target(live_llm_config)
    repo = tmp_path / "batch_conflict_repo"
    orig_shared = (
        "def add_tax(amount: int) -> int:\n"
        "    return amount  # BUG: should add 10% (amount * 110 // 100)\n\n"
        "def apply_discount(amount: int) -> int:\n"
        "    return amount  # BUG: should subtract 10% (amount * 90 // 100)\n"
    )
    _init_git_repo(repo, {"shared.py": orig_shared})

    store = SessionStore(tmp_path / "v59_03.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = _live_llm(live_llm_config)
    try:
        orch = ParallelWorkerOrchestrator(
            llm=llm,
            sandbox=LocalSandbox(repo),
            store=store,
            max_concurrency=2,
            max_steps=10,
        )
        orch_rep = await orch.run_batch(
            tasks=[
                ParallelWorkerTask(
                    id="tax_worker",
                    task=(
                        "Edit shared.py so add_tax(amount) returns amount * 110 // 100. Do not run shell/pytest "
                        "commands; stop immediately and report after editing shared.py."
                    ),
                    focus_paths=["shared.py"],
                ),
                ParallelWorkerTask(
                    id="discount_worker",
                    task=(
                        "Edit shared.py so apply_discount(amount) returns amount * 90 // 100. Do not run shell/pytest "
                        "commands; stop immediately and report after editing shared.py."
                    ),
                    focus_paths=["shared.py"],
                ),
            ],
            session_id=sess["id"],
            run_id="run_v59_03",
            auto_review=False,
        )
        assert orch_rep.all_succeeded, orch_rep.to_dict()
        handoff_ids = [o.handoff_id for o in orch_rep.outcomes if o.handoff_id]
        assert len(handoff_ids) == 2

        with pytest.raises(BatchHandoffConflictError) as exc_info:
            await batch_adopt_worker_handoffs(
                store=store,
                main_workspace=repo,
                handoff_ids=handoff_ids,
                run_verification=False,
                expected_session_id=sess["id"],
            )
        assert "shared.py" in exc_info.value.overlapping_paths
        assert len(exc_info.value.overlapping_paths["shared.py"]) == 2
        # Main workspace file MUST remain completely untouched byte-for-byte
        assert (repo / "shared.py").read_text(encoding="utf-8") == orig_shared
        for hid in handoff_ids:
            row = store.get_worker_handoff(hid)
            assert row is not None and row["status"] == "pending"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v59_04_fastapi_review_and_fix_and_batch_adopt_endpoints(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """FastAPI E2E: POST /review-and-fix heals a live diff to approve, and POST /handoffs/batch-adopt merges & 409s."""
    _guard_target(live_llm_config)

    # Repo 1: review-and-fix endpoint test
    heal_repo = tmp_path / "api_heal_repo"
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
        "    # BUG: division by zero when units <= 0 and accepts negative total\n"
        "    return total / units\n",
        encoding="utf-8",
    )

    # Repo 2: batch-adopt endpoint test (disjoint + overlapping 409)
    batch_repo = tmp_path / "api_batch_repo"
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

    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "api_v59.db",
        forge_tenant_rpm_limit=2000,
        forge_tenant_tpm_limit=20_000_000,
    )
    app = create_app(cfg)
    store: SessionStore = app.state.store

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # ---- Part A: POST /api/sessions/{sid}/review-and-fix ----
        r_s1 = await client.post(
            "/api/sessions",
            json={"workspace": str(heal_repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_s1.status_code == 200
        sid1 = r_s1.json()["session"]["id"]

        r_heal = await client.post(
            f"/api/sessions/{sid1}/review-and-fix",
            json={
                "instructions": (
                    "unit_rate(total, units) must validate units > 0 and total >= 0 (raising ValueError otherwise) "
                    "and return total / units, passing test_rate.py."
                ),
                "focus_paths": ["rate.py", "test_rate.py"],
                "max_fix_rounds": 2,
                "verify_cmd": f'"{sys.executable}" -m pytest -q',
            },
        )
        assert r_heal.status_code == 200, r_heal.text
        pipe = r_heal.json()["pipeline"]
        assert pipe["initial_verdict"] == "request_changes", pipe
        assert pipe["converged"] is True, pipe
        assert pipe["final_verdict"] == "approve", pipe
        assert _run_pytest(heal_repo).returncode == 0

        # ---- Part B: POST /api/sessions/{sid}/handoffs/batch-adopt ----
        r_s2 = await client.post(
            "/api/sessions",
            json={"workspace": str(batch_repo), "provider": "openai", "model": live_llm_config.model},
        )
        assert r_s2.status_code == 200
        sid2 = r_s2.json()["session"]["id"]

        llm = _live_llm(live_llm_config)
        try:
            orch = ParallelWorkerOrchestrator(
                llm=llm,
                sandbox=LocalSandbox(batch_repo),
                store=store,
                max_concurrency=2,
                max_steps=12,
            )
            orch_rep = await orch.run_batch(
                tasks=[
                    ParallelWorkerTask(
                        id="fix_alpha",
                        task=(
                            "Edit ONLY alpha.py so alpha_val() returns 11. Do not run shell/pytest commands "
                            "or touch other files; stop immediately and report after editing alpha.py."
                        ),
                        focus_paths=["alpha.py"],
                    ),
                    ParallelWorkerTask(
                        id="fix_beta",
                        task=(
                            "Edit ONLY beta.py so beta_val() returns 22. Do not run shell/pytest commands "
                            "or touch other files; stop immediately and report after editing beta.py."
                        ),
                        focus_paths=["beta.py"],
                    ),
                ],
                session_id=sid2,
                run_id="run_v59_04",
                auto_review=False,
            )
            assert orch_rep.all_succeeded, orch_rep.to_dict()
            hids = [o.handoff_id for o in orch_rep.outcomes if o.handoff_id]
            assert len(hids) == 2
        finally:
            await llm.aclose()

        r_batch = await client.post(
            f"/api/sessions/{sid2}/handoffs/batch-adopt",
            json={"handoff_ids": hids, "run_verification": False},
        )
        assert r_batch.status_code == 200, r_batch.text
        body = r_batch.json()
        assert body["status"] == "adopted"
        assert set(body["adopted_paths"]) >= {"alpha.py", "beta.py"}
        assert _run_pytest(batch_repo).returncode == 0

        # Re-submitting already-adopted handoffs must deterministically return 409 Conflict
        r_dup = await client.post(
            f"/api/sessions/{sid2}/handoffs/batch-adopt",
            json={"handoff_ids": hids, "run_verification": False},
        )
        assert r_dup.status_code == 409, r_dup.text
