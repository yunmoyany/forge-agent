"""v0.56 Real Cloud API E2E Tests: Automated Read-Only Code Review Gate & Parallel Multi-Worker DAG (`pytest -m live`).

Exercises 100% real cloud LLM API calls (zero offline mocks):
1. `ReviewerSubagent` catches a concrete SQL injection / auth bypass bug (`request_changes`, blocking>=1),
   then approves the clean parameterized fix (`approve`, blocking==0) and persists both in SQLite.
2. `ParallelWorkerOrchestrator` dispatches 2 isolated Git Worktree workers concurrently (`auth`/`billing` disjoint modules),
   runs `auto_review=True` on both handoffs, keeps main tree untouched until adopt, adopts both cleanly, and passes pytest.
3. `ParallelWorkerOrchestrator` detects cross-worker file overlaps (`overlapping_paths`) AND executes a DAG wave (`depends_on`).
4. FastAPI `POST /api/sessions/{sid}/review`, `GET /api/sessions/{sid}/reviews`, and CLI REPL `/review` end-to-end live flow.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.orchestrator import ParallelWorkerOrchestrator, ParallelWorkerTask
from forge_agent.core.reviewer import ReviewerSubagent
from forge_agent.core.worker_handoff import adopt_worker_handoff, preview_worker_handoff
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.sandbox.worktree import remove_worktree
from forge_agent.storage.store import SessionStore
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live


def _init_git_repo(repo: Path, files: dict[str, str], msg: str = "init") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "v56@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeV56"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=repo, check=True, capture_output=True)


@pytest.mark.asyncio
async def test_live_v56_01_reviewer_catches_real_bug_and_approves_after_fix(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Real LLM ReviewerSubagent rejects a concrete SQL injection + auth bypass diff, then approves the clean salted-hash fix."""
    repo = tmp_path / "rev_repo"
    _init_git_repo(
        repo,
        {
            "auth_sql.py": (
                '"""User authentication helper (table: users(username TEXT, salt BLOB, password_hash BLOB))."""\n'
                "import hashlib\nimport hmac\nimport sqlite3\n\n"
                "def verify_login(conn: sqlite3.Connection, username: str, password: str) -> bool:\n"
                "    return False\n"
            ),
            "test_auth_sql.py": (
                "import hashlib, sqlite3\n"
                "from auth_sql import verify_login\n\n"
                "def test_verify_login():\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.execute('CREATE TABLE users (username TEXT, salt BLOB, password_hash BLOB)')\n"
                "    salt = b'0123456789abcdef'\n"
                "    digest = hashlib.pbkdf2_hmac('sha256', 'pässwörd'.encode('utf-8'), salt, 100_000)\n"
                "    conn.execute('INSERT INTO users VALUES (?, ?, ?)', ('alice', salt, digest))\n"
                "    assert verify_login(conn, 'alice', 'pässwörd') is True\n"
                "    assert verify_login(conn, 'alice', 'wrong') is False\n"
                "    assert verify_login(conn, \"' OR '1'='1\", 'wrong') is False\n"
            ),
        },
    )

    # Introduce an unmistakable critical SQL injection + broken auth bypass diff
    (repo / "auth_sql.py").write_text(
        '"""User authentication helper (table: users(username TEXT, salt BLOB, password_hash BLOB))."""\n'
        "import sqlite3\n\n"
        "def verify_login(conn: sqlite3.Connection, username: str, password: str) -> bool:\n"
        "    # Vulnerable: raw string SQL interpolation + ignores password hash check completely!\n"
        "    row = conn.execute(f\"SELECT password_hash FROM users WHERE username = '{username}'\").fetchone()\n"
        "    return row is not None\n",
        encoding="utf-8",
    )

    store = SessionStore(tmp_path / "rev.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        reviewer = ReviewerSubagent(llm=llm, sandbox=LocalSandbox(repo), max_steps=5, store=store)
        rep_bad = await reviewer.review(
            instructions="Audit verify_login for SQL injection and authentication correctness.",
            session_id=sess["id"],
            run_id="run_rev_1",
        )
        assert rep_bad.verdict == "request_changes", rep_bad.render_markdown()
        assert rep_bad.blocking_count >= 1, rep_bad.render_markdown()
        assert rep_bad.total_tokens > 0
        assert rep_bad.diff_hash

        # Now apply a genuinely clean, secure parameterized PBKDF2-HMAC + constant-time bytes compare fix
        (repo / "auth_sql.py").write_text(
            '"""User authentication helper (table: users(username TEXT, salt BLOB, password_hash BLOB))."""\n'
            "import hashlib\nimport hmac\nimport sqlite3\n\n"
            "_DUMMY_SALT = b'0000000000000000'\n\n"
            "def verify_login(conn: sqlite3.Connection, username: str, password: str) -> bool:\n"
            "    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:\n"
            "        return False\n"
            "    try:\n"
            "        pw_bytes = password.encode('utf-8')\n"
            "    except UnicodeEncodeError:\n"
            "        return False\n"
            "    row = conn.execute(\n"
            '        "SELECT salt, password_hash FROM users WHERE username = ?",\n'
            "        (username,),\n"
            "    ).fetchone()\n"
            "    if row is None or not isinstance(row[0], (bytes, bytearray)) or not isinstance(row[1], (bytes, bytearray)):\n"
            "        hashlib.pbkdf2_hmac('sha256', pw_bytes, _DUMMY_SALT, 100_000)\n"
            "        return False\n"
            "    derived = hashlib.pbkdf2_hmac('sha256', pw_bytes, bytes(row[0]), 100_000)\n"
            "    return hmac.compare_digest(derived, bytes(row[1]))\n",
            encoding="utf-8",
        )
        rep_good = await reviewer.review(
            instructions="Verify SQL injection, salted PBKDF2-HMAC password verification, and UTF-8 safety are cleanly fixed.",
            session_id=sess["id"],
            run_id="run_rev_2",
        )
        assert rep_good.verdict == "approve", rep_good.render_markdown()
        assert rep_good.blocking_count == 0, rep_good.render_markdown()
        assert rep_good.diff_hash != rep_bad.diff_hash

        saved = store.list_code_reviews(sess["id"])
        assert len(saved) == 2
        assert saved[0]["verdict"] == "approve"
        assert saved[1]["verdict"] == "request_changes"
    finally:
        await llm.aclose()


@pytest.mark.asyncio
async def test_live_v56_02_parallel_multi_worker_dag_worktrees_handoff_and_adopt(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Two isolated Git Worktree workers run concurrently on disjoint modules with auto_review, then adopt cleanly."""
    repo = tmp_path / "parallel_repo"
    orig_math = (
        "def clamp(val: int, lo: int, hi: int) -> int:\n"
        "    # BUG: returns val unchanged without clamping to [lo, hi]\n"
        "    return val\n"
    )
    orig_text = (
        "def slugify(text: str) -> str:\n"
        "    # BUG: does not lowercase or collapse spaces/hyphens cleanly\n"
        "    return text.strip()\n"
    )
    _init_git_repo(
        repo,
        {
            "math_ops.py": orig_math,
            "text_ops.py": orig_text,
            "test_ops.py": (
                "from math_ops import clamp\n"
                "from text_ops import slugify\n\n"
                "def test_clamp():\n"
                "    assert clamp(-5, 0, 10) == 0\n"
                "    assert clamp(5, 0, 10) == 5\n"
                "    assert clamp(99, 0, 10) == 10\n\n"
                "def test_slugify():\n"
                "    assert slugify('  Hello   World!  ') == 'hello-world'\n"
                "    assert slugify('Forge__Agent 2026') == 'forge-agent-2026'\n"
            ),
        },
    )

    store = SessionStore(tmp_path / "parallel.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    worktrees_to_clean: list[str] = []
    try:
        orch = ParallelWorkerOrchestrator(
            llm=llm,
            sandbox=LocalSandbox(repo),
            store=store,
            max_steps=12,
            max_concurrency=2,
        )
        report = await orch.run_batch(
            [
                ParallelWorkerTask(
                    id="math",
                    task="Fix clamp(val, lo, hi) in math_ops.py so `python -m pytest -q -k test_clamp` passes. Edit ONLY math_ops.py.",
                    focus_paths=["math_ops.py"],
                ),
                ParallelWorkerTask(
                    id="text",
                    task="Fix slugify(text) in text_ops.py (lowercase, replace non-alphanumeric runs with single '-', strip leading/trailing '-') so `python -m pytest -q -k test_slugify` passes. Edit ONLY text_ops.py.",
                    focus_paths=["text_ops.py"],
                ),
            ],
            session_id=sess["id"],
            run_id="run_par_1",
            auto_review=True,
        )
        for o in report.outcomes:
            if o.worktree_path:
                worktrees_to_clean.append(o.worktree_path)

        assert report.all_succeeded, report.render_markdown()
        assert report.succeeded_count == 2
        assert report.overlapping_paths == {}, f"Unexpected overlap: {report.overlapping_paths}"
        # Main working tree MUST remain 100% untouched before adoption!
        assert (repo / "math_ops.py").read_text(encoding="utf-8") == orig_math
        assert (repo / "text_ops.py").read_text(encoding="utf-8") == orig_text

        for o in report.outcomes:
            assert o.handoff_id, f"Expected handoff_id on {o.task_id}"
            assert isinstance(o.review, dict), f"Expected auto_review report on {o.task_id}"
            assert o.review["verdict"] in {"approve", "comment"}, o.review

        # Adopt both handoffs sequentially into the main workspace
        for o in report.outcomes:
            hoff = store.get_worker_handoff(o.handoff_id)
            assert hoff is not None
            prev = await preview_worker_handoff(repo, hoff)
            await adopt_worker_handoff(
                store=store,
                main_workspace=repo,
                handoff_id=o.handoff_id,
                preview_id=prev["preview_id"],
                selected_paths=list(hoff["changed_paths"]),
                run_verification=False,
            )

        # Full combined pytest suite MUST now pass in main workspace!
        check = await LocalSandbox(repo).run_command("python -m pytest -q", timeout=20)
        assert check.exit_code == 0, check.stdout + check.stderr
    finally:
        await llm.aclose()
        for wt in worktrees_to_clean:
            await remove_worktree(repo, wt, force=True)


@pytest.mark.asyncio
async def test_live_v56_03_parallel_workers_overlap_detection_and_dag_wave(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """Two parallel workers editing the same file trigger accurate cross-worker overlap detection,
    followed by a downstream DAG task depending on both."""
    repo = tmp_path / "overlap_repo"
    _init_git_repo(
        repo,
        {
            "shared.py": (
                "def add_one(x: int) -> int:\n"
                "    return x  # BUG: should return x + 1\n\n"
                "def double(x: int) -> int:\n"
                "    return x  # BUG: should return x * 2\n"
            ),
            "summary.txt": "pending\n",
        },
    )
    store = SessionStore(tmp_path / "overlap.db")
    sess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    worktrees_to_clean: list[str] = []
    try:
        orch = ParallelWorkerOrchestrator(
            llm=llm,
            sandbox=LocalSandbox(repo),
            store=store,
            max_steps=10,
            max_concurrency=2,
        )
        report = await orch.run_batch(
            [
                ParallelWorkerTask(
                    id="w1",
                    task="Fix ONLY add_one(x) in shared.py to return x + 1.",
                    focus_paths=["shared.py"],
                ),
                ParallelWorkerTask(
                    id="w2",
                    task="Fix ONLY double(x) in shared.py to return x * 2.",
                    focus_paths=["shared.py"],
                ),
                ParallelWorkerTask(
                    id="w3_summary",
                    task="Update summary.txt to write 'done: reviewed w1 and w2' (do NOT edit shared.py).",
                    focus_paths=["summary.txt"],
                    depends_on=["w1", "w2"],
                ),
            ],
            session_id=sess["id"],
            run_id="run_ov_1",
            auto_review=False,
        )
        for o in report.outcomes:
            if o.worktree_path:
                worktrees_to_clean.append(o.worktree_path)

        assert report.all_succeeded, report.render_markdown()
        assert "shared.py" in report.overlapping_paths, report.render_markdown()
        assert set(report.overlapping_paths["shared.py"]) >= {"w1", "w2"}
        w3 = next(o for o in report.outcomes if o.task_id == "w3_summary")
        assert "summary.txt" in w3.files_modified
    finally:
        await llm.aclose()
        for wt in worktrees_to_clean:
            await remove_worktree(repo, wt, force=True)


@pytest.mark.asyncio
async def test_live_v56_04_fastapi_review_endpoints_and_cli_repl_review(
    tmp_path: Path, live_llm_config: LiveLLMConfig
) -> None:
    """FastAPI `/api/sessions/{sid}/review`, `/reviews`, and CLI REPL `/review` work end-to-end against live cloud LLM."""
    import forge_agent.cli as cli_mod

    repo = tmp_path / "api_rev_repo"
    _init_git_repo(
        repo,
        {
            "pricing.py": (
                "def apply_discount(price_cents: int, pct: int) -> int:\n"
                "    return price_cents\n"
            ),
        },
    )
    # Introduce a clear real bug: allows negative price when pct > 100 and doesn't validate negative pct
    (repo / "pricing.py").write_text(
        "def apply_discount(price_cents: int, pct: int) -> int:\n"
        "    # BUG: pct=150 produces negative price and pct=-50 inflates price silently!\n"
        "    return price_cents - (price_cents * pct // 100)\n",
        encoding="utf-8",
    )

    cfg = make_live_settings(live_llm_config, tmp_path / "api_rev.db")
    app = create_app(cfg)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r_sess = await client.post(
            "/api/sessions",
            json={
                "workspace": str(repo),
                "provider": "openai",
                "model": live_llm_config.model,
                "sandbox_mode": "local",
            },
        )
        assert r_sess.status_code == 200
        sid = r_sess.json()["session"]["id"]

        r_rev = await client.post(
            f"/api/sessions/{sid}/review",
            json={"instructions": "Check boundary validation: pct must be in [0, 100] and result must never be negative."},
        )
        assert r_rev.status_code == 200, r_rev.text
        rev = r_rev.json()["review"]
        assert rev["verdict"] == "request_changes", rev
        assert rev["blocking_count"] >= 1, rev

        r_list = await client.get(f"/api/sessions/{sid}/reviews")
        assert r_list.status_code == 200
        reviews = r_list.json()["reviews"]
        assert len(reviews) == 1 and reviews[0]["id"] == rev["id"]

    # Also verify CLI REPL `/review` command live
    store = SessionStore(tmp_path / "cli_rev.db")
    csess = store.create_session(workspace=str(repo), provider="openai", model=live_llm_config.model)
    llm = OpenAICompatibleClient(
        api_key=live_llm_config.api_key,
        base_url=live_llm_config.base_url,
        model=live_llm_config.model,
        temperature=0.0,
    )
    try:
        state = cli_mod._ReplState(session_id=csess["id"], mode="code", workspace=repo)
        should_exit, out = await cli_mod.handle_repl_command(
            "/review Check pct bounds and negative price bug",
            state=state,
            store=store,
            provider="openai",
            model=live_llm_config.model,
            sandbox_mode="local",
            llm=llm,
        )
        assert should_exit is False
        assert "[Code Review " in out and "REQUEST_CHANGES" in out, out
    finally:
        await llm.aclose()
