"""SQLite persistence layer for sessions, message history, branching, and trace spans."""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from forge_agent.storage.tasks import validate_dependencies


def _cache_rate(hits: int, total: int) -> float | None:
    return round(100 * hits / total, 2) if total else None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_utc_iso(value: Any) -> str:
    """Normalize an ISO-8601 timestamp to canonical UTC ``+00:00`` text.

    SQLite stores timestamps as TEXT; lexical comparison only matches instant
    order when every side uses the same UTC offset representation. Query bounds
    using a trailing ``Z`` or an explicit offset such as ``+08:00`` must therefore
    be normalized before comparing them with persisted UTC timestamps.
    Unparseable values are returned stripped so legacy callers keep their old
    (non-matching) behavior instead of raising inside SQL filters.
    """
    raw = str(value if value is not None else "").strip()
    if not raw:
        return raw
    candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return raw
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return raw


def _pid_is_alive(pid: Any) -> bool:
    """Best-effort cross-platform process liveness check (never signals/kills)."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError, OverflowError):
        return False
    if pid_int <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.GetExitCodeProcess.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            handle = kernel32.OpenProcess(0x1000, False, pid_int)  # QUERY_LIMITED_INFORMATION
            if not handle:
                # ERROR_ACCESS_DENIED means the process exists but is protected.
                return int(ctypes.get_last_error()) == 5
            try:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return True
                return int(exit_code.value) == 259  # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            # Conservative: if liveness cannot be determined, do not reap the run.
            return True
    try:
        os.kill(pid_int, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


_SCHEDULER_MODES = ("strict", "default", "auto")


def _normalize_scheduled_permission_mode(value: Any, *, default: str | None = None) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is not None:
            return default
        raise ValueError("permission_mode is required.")
    if not isinstance(value, str):
        raise ValueError("permission_mode must be a string.")
    mode = value.strip().lower()
    if mode not in _SCHEDULER_MODES:
        raise ValueError(
            "Invalid permission_mode for scheduled jobs: only strict, default, auto are allowed."
        )
    return mode


def _chunked(items: list[Any], size: int = 400) -> Iterator[list[Any]]:
    step = max(1, int(size))
    for idx in range(0, len(items), step):
        yield items[idx : idx + step]


def _is_fts5_missing_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "no such module" in msg or "no such table" in msg


_EPISODIC_CATEGORIES = frozenset({"bugfix", "build_cmd", "architecture", "pitfall", "convention"})


def _episodic_workspace_key(workspace: str | Path) -> str:
    return Path(workspace).resolve().as_posix().lower()


_CJK_STOP_BIGRAMS = frozenset(
    {"怎么", "怎样", "如何", "请问", "一下", "什么", "可以", "应该", "这个", "那个", "帮我", "给我", "为啥"}
)


def _bm25_relevance_bonus(rank: float | None) -> float:
    """Monotonic BM25 bonus: SQLite bm25() returns <=0 and MORE NEGATIVE means MORE relevant."""
    if rank is None:
        return 0.0
    try:
        return math.log1p(max(0.0, -float(rank)))
    except (TypeError, ValueError):
        return 0.0


def _episodic_cjk_runs(query: str) -> list[str]:
    return re.findall(r"[\u4e00-\u9fff]{2,}", query or "")


def _episodic_cjk_bigrams(query: str) -> list[str]:
    bigrams: list[str] = []
    for run in _episodic_cjk_runs(query):
        for i in range(len(run) - 1):
            bg = run[i : i + 2]
            if bg not in _CJK_STOP_BIGRAMS and bg not in bigrams:
                bigrams.append(bg)
    return bigrams[:32]


def _episodic_query_tokens(query: str) -> list[str]:
    tokens = re.findall(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", query.lower())
    tokens.extend(_episodic_cjk_bigrams(query))
    for run in _episodic_cjk_runs(query):
        if 3 <= len(run) <= 20:
            tokens.append(run)
    seen: set[str] = set()
    out: list[str] = []
    for tok in tokens:
        tok = tok.strip()
        if len(tok) < 2 or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
        if len(out) >= 24:
            break
    return out


class SessionStore:
    """Lightweight SQLite store supporting session branching and full trace observability."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fts5_available = False
        self._init_db()

    @contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None if immediate else "",
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=10000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if conn.in_transaction:
                conn.commit()
        except Exception:
            if conn.in_transaction:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()

    def _migrate_scheduled_jobs_mode_check(self) -> None:
        """Rebuild legacy ``scheduled_jobs`` tables so the DB-level CHECK exists.

        SQLite cannot add a CHECK constraint with ALTER TABLE. The rebuild runs on
        a dedicated connection with ``foreign_keys=OFF`` so dropping the old
        parent table never cascades into ``job_runs``. Invalid legacy modes
        (for example ``turbo``) are mapped fail-closed to ``default``.
        """
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=10000;")
            conn.execute("PRAGMA foreign_keys=OFF;")
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='scheduled_jobs'"
            ).fetchone()
            table_sql = str(row["sql"] or "") if row is not None else ""
            has_mode_check = bool(
                re.search(r"check\s*\(\s*permission_mode\s+in\s*\(", table_sql, re.IGNORECASE)
            )
            if table_sql and not has_mode_check:
                conn.execute("DROP TABLE IF EXISTS scheduled_jobs__new")
                conn.execute(
                    """
                    CREATE TABLE scheduled_jobs__new (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        workspace TEXT NOT NULL,
                        cron_expr TEXT NOT NULL,
                        job_type TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        max_cost_usd REAL NOT NULL DEFAULT 0.25,
                        daily_budget_usd REAL NOT NULL DEFAULT 1.00,
                        permission_mode TEXT NOT NULL DEFAULT 'auto'
                            CHECK (permission_mode IN ('strict', 'default', 'auto')),
                        next_run_at TEXT NOT NULL,
                        last_run_at TEXT DEFAULT NULL,
                        last_status TEXT DEFAULT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO scheduled_jobs__new (
                        id, name, workspace, cron_expr, job_type, payload_json,
                        enabled, max_cost_usd, daily_budget_usd, permission_mode,
                        next_run_at, last_run_at, last_status, created_at, updated_at
                    )
                    SELECT
                        id, name, workspace, cron_expr, job_type, payload_json,
                        enabled, max_cost_usd, daily_budget_usd,
                        CASE
                            WHEN lower(trim(COALESCE(permission_mode, ''))) IN ('strict', 'default', 'auto')
                                THEN lower(trim(permission_mode))
                            ELSE 'default'
                        END,
                        next_run_at, last_run_at, last_status, created_at, updated_at
                    FROM scheduled_jobs
                    """
                )
                conn.execute("DROP TABLE scheduled_jobs")
                conn.execute("ALTER TABLE scheduled_jobs__new RENAME TO scheduled_jobs")
            conn.commit()
        except Exception:
            if conn.in_transaction:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    sandbox_mode TEXT NOT NULL DEFAULT 'local',
                    provider TEXT NOT NULL DEFAULT 'openai',
                    provider_id TEXT NOT NULL DEFAULT '',
                    model TEXT NOT NULL DEFAULT '',
                    parent_session_id TEXT,
                    forked_from_seq INTEGER,
                    is_pinned INTEGER NOT NULL DEFAULT 0,
                    is_archived INTEGER NOT NULL DEFAULT 0,
                    todos_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL DEFAULT '',
                    reasoning_content TEXT NOT NULL DEFAULT '',
                    tool_calls_json TEXT,
                    tool_call_id TEXT,
                    name TEXT,
                    is_compacted INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_messages_session_seq
                    ON messages(session_id, seq);

                CREATE TABLE IF NOT EXISTS todo_history (
                    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    seq INTEGER NOT NULL, todos_json TEXT NOT NULL, PRIMARY KEY(session_id,seq)
                );
                CREATE TABLE IF NOT EXISTS run_progress (
                    session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
                    run_id TEXT NOT NULL, phase TEXT NOT NULL, step INTEGER NOT NULL,
                    tool TEXT NOT NULL, prompt TEXT NOT NULL, acceptance TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS prompt_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    prompt TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS session_prefix (
                    session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
                    state_json TEXT NOT NULL,
                    request_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS usage_ledger (
                    trace_id INTEGER PRIMARY KEY, kind TEXT NOT NULL, model TEXT NOT NULL,
                    calls INTEGER NOT NULL, prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL,
                    cached_tokens INTEGER NOT NULL, cost_usd REAL NOT NULL, price_revision TEXT NOT NULL,
                    created_at TEXT NOT NULL, hidden_at TEXT DEFAULT NULL
                );
                CREATE TABLE IF NOT EXISTS store_migrations (name TEXT PRIMARY KEY);

                CREATE TABLE IF NOT EXISTS traces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    step INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_traces_session
                    ON traces(session_id, id);

                CREATE TABLE IF NOT EXISTS file_checkpoints (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    step INTEGER NOT NULL,
                    tool_name TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    existed INTEGER NOT NULL DEFAULT 1,
                    before_content TEXT,
                    diff_text TEXT NOT NULL DEFAULT '',
                    rolled_back INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    rolled_back_at TEXT,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_checkpoints_session
                    ON file_checkpoints(session_id, created_at);

                CREATE TABLE IF NOT EXISTS workspace_snapshots (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    step INTEGER NOT NULL,
                    trigger_tool TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    tree_sha TEXT NOT NULL,
                    diff_preview TEXT NOT NULL DEFAULT '',
                    restored INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    restored_at TEXT,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_snapshots_session
                    ON workspace_snapshots(session_id, created_at);

                CREATE INDEX IF NOT EXISTS idx_traces_run
                    ON traces(run_id, id);

                CREATE INDEX IF NOT EXISTS idx_checkpoints_run
                    ON file_checkpoints(session_id, run_id, id);

                CREATE TABLE IF NOT EXISTS worker_handoffs (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    subagent_id TEXT NOT NULL,
                    task_id TEXT NOT NULL DEFAULT '',
                    task_prompt TEXT NOT NULL DEFAULT '',
                    main_workspace TEXT NOT NULL,
                    worktree_path TEXT NOT NULL DEFAULT '',
                    worktree_branch TEXT NOT NULL DEFAULT '',
                    base_commit TEXT NOT NULL DEFAULT '',
                    changed_paths_json TEXT NOT NULL DEFAULT '[]',
                    files_json TEXT NOT NULL DEFAULT '[]',
                    patch_text TEXT NOT NULL DEFAULT '',
                    worker_status TEXT NOT NULL DEFAULT 'reported',
                    worker_verification_json TEXT NOT NULL DEFAULT '[]',
                    worker_revision TEXT NOT NULL DEFAULT '',
                    worker_verification_stale INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'pending',
                    adopted_paths_json TEXT NOT NULL DEFAULT '[]',
                    adopted_hunks_json TEXT NOT NULL DEFAULT '{}',
                    undo_snapshot_id TEXT NOT NULL DEFAULT '',
                    undo_state_json TEXT NOT NULL DEFAULT '{}',
                    acceptance_status TEXT NOT NULL DEFAULT 'stale',
                    final_verification_json TEXT NOT NULL DEFAULT '[]',
                    final_revision TEXT NOT NULL DEFAULT '',
                    retry_of TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_worker_handoffs_session
                    ON worker_handoffs(session_id, created_at);

                CREATE TABLE IF NOT EXISTS approval_requests (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    step INTEGER NOT NULL,
                    tool_call_id TEXT NOT NULL DEFAULT '',
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL DEFAULT '{}',
                    reason TEXT NOT NULL DEFAULT '',
                    risk_level TEXT NOT NULL DEFAULT 'medium',
                    status TEXT NOT NULL DEFAULT 'pending',
                    comment TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_approval_requests_session
                    ON approval_requests(session_id, created_at);

                CREATE TABLE IF NOT EXISTS code_reviews (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    run_id TEXT NOT NULL DEFAULT '',
                    handoff_id TEXT NOT NULL DEFAULT '',
                    diff_hash TEXT NOT NULL DEFAULT '',
                    verdict TEXT NOT NULL,
                    blocking_count INTEGER NOT NULL DEFAULT 0,
                    summary TEXT NOT NULL DEFAULT '',
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    files_reviewed_json TEXT NOT NULL DEFAULT '[]',
                    model TEXT NOT NULL DEFAULT '',
                    total_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_code_reviews_session
                    ON code_reviews(session_id, created_at);

                CREATE TABLE IF NOT EXISTS episodic_memories (
                    id TEXT PRIMARY KEY,
                    workspace_key TEXT NOT NULL,
                    source_session_id TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'bugfix',
                    problem_pattern TEXT NOT NULL,
                    root_cause TEXT NOT NULL DEFAULT '',
                    solution TEXT NOT NULL,
                    related_paths_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    confidence REAL NOT NULL DEFAULT 0.8,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    last_used_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_episodic_workspace
                    ON episodic_memories(workspace_key, updated_at DESC);

                CREATE TABLE IF NOT EXISTS scheduled_jobs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    cron_expr TEXT NOT NULL,
                    job_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    max_cost_usd REAL NOT NULL DEFAULT 0.25,
                    daily_budget_usd REAL NOT NULL DEFAULT 1.00,
                    permission_mode TEXT NOT NULL DEFAULT 'auto'
                        CHECK (permission_mode IN ('strict', 'default', 'auto')),
                    next_run_at TEXT NOT NULL,
                    last_run_at TEXT DEFAULT NULL,
                    last_status TEXT DEFAULT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS job_runs (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT DEFAULT NULL,
                    session_id TEXT DEFAULT NULL,
                    exit_code INTEGER DEFAULT NULL,
                    total_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    summary TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    owner_pid INTEGER DEFAULT NULL,
                    owner_instance TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY(job_id) REFERENCES scheduled_jobs(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_job_runs_job ON job_runs(job_id, started_at DESC);

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT UNIQUE NOT NULL,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT 'local',
                    session_id TEXT DEFAULT '',
                    event_type TEXT NOT NULL,
                    resource TEXT NOT NULL DEFAULT '',
                    outcome TEXT NOT NULL DEFAULT 'ok',
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

                CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event_type, ts DESC);
                """
            )
        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS episodic_memories_fts USING fts5(
                        memory_id UNINDEXED, workspace_key UNINDEXED,
                        title, problem_pattern, root_cause, solution, tags
                    )
                    """
                )
                self._fts5_available = True
            except sqlite3.OperationalError:
                self._fts5_available = False
        # Legacy v0.67 databases were created without the permission_mode CHECK.
        self._migrate_scheduled_jobs_mode_check()
        # Run schema column migrations atomically under BEGIN IMMEDIATE so concurrent startups never race on ALTER TABLE
        with self._connect(immediate=True) as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
            if "is_pinned" not in cols:
                conn.execute("ALTER TABLE sessions ADD COLUMN is_pinned INTEGER NOT NULL DEFAULT 0")
            if "is_archived" not in cols:
                conn.execute("ALTER TABLE sessions ADD COLUMN is_archived INTEGER NOT NULL DEFAULT 0")
            if "todos_json" not in cols:
                conn.execute("ALTER TABLE sessions ADD COLUMN todos_json TEXT NOT NULL DEFAULT '[]'")
            # Old databases only have the current list. Never assign it to earlier turns.
            conn.execute("""
                INSERT OR IGNORE INTO todo_history
                SELECT s.id, COALESCE((SELECT MAX(seq) FROM messages WHERE session_id=s.id),0), s.todos_json
                FROM sessions s WHERE s.todos_json != '[]'
                AND NOT EXISTS (SELECT 1 FROM todo_history h WHERE h.session_id=s.id)
            """)
            if "provider_id" not in cols:
                conn.execute("ALTER TABLE sessions ADD COLUMN provider_id TEXT NOT NULL DEFAULT ''")
            if "after_version" not in {r["name"] for r in conn.execute("PRAGMA table_info(file_checkpoints)")}:
                conn.execute("ALTER TABLE file_checkpoints ADD COLUMN after_version TEXT")
            if "after_tree" not in {r["name"] for r in conn.execute("PRAGMA table_info(workspace_snapshots)")}:
                conn.execute("ALTER TABLE workspace_snapshots ADD COLUMN after_tree TEXT")
            if "draft" not in {r["name"] for r in conn.execute("PRAGMA table_info(prompt_queue)")}:
                conn.execute("ALTER TABLE prompt_queue ADD COLUMN draft INTEGER NOT NULL DEFAULT 0")
            if "revision" not in {r["name"] for r in conn.execute("PRAGMA table_info(run_progress)")}:
                conn.execute("ALTER TABLE run_progress ADD COLUMN revision TEXT NOT NULL DEFAULT ''")
            ledger_cols = {r["name"] for r in conn.execute("PRAGMA table_info(usage_ledger)")}
            if "cache_reported" not in ledger_cols:
                # Preserve historical rates. Old rows cannot distinguish missing data from zero.
                conn.execute("ALTER TABLE usage_ledger ADD COLUMN cache_reported INTEGER DEFAULT 1")
            if "cache_warm" not in ledger_cols:
                conn.execute("ALTER TABLE usage_ledger ADD COLUMN cache_warm INTEGER DEFAULT 0")
            if "hidden_at" not in ledger_cols:
                conn.execute("ALTER TABLE usage_ledger ADD COLUMN hidden_at TEXT DEFAULT NULL")
            if conn.execute("INSERT OR IGNORE INTO store_migrations VALUES ('usage_v1')").rowcount:
                for trace in conn.execute("SELECT id FROM traces WHERE kind IN ('llm','subagent','tool')"):
                    self._bill_trace(conn, trace["id"], "legacy")
            job_run_cols = {r["name"] for r in conn.execute("PRAGMA table_info(job_runs)")}
            if "owner_pid" not in job_run_cols:
                conn.execute("ALTER TABLE job_runs ADD COLUMN owner_pid INTEGER DEFAULT NULL")
            if "owner_instance" not in job_run_cols:
                conn.execute(
                    "ALTER TABLE job_runs ADD COLUMN owner_instance TEXT NOT NULL DEFAULT ''"
                )
            # Repair legacy duplicate running rows before enforcing the one-running partial index.
            running_rows = conn.execute(
                """
                SELECT id, job_id FROM job_runs
                WHERE status = 'running'
                ORDER BY job_id ASC, started_at DESC, rowid DESC
                """
            ).fetchall()
            seen_running_jobs: set[str] = set()
            duplicate_run_ids: list[str] = []
            for running_row in running_rows:
                running_job_id = str(running_row["job_id"])
                if running_job_id in seen_running_jobs:
                    duplicate_run_ids.append(str(running_row["id"]))
                else:
                    seen_running_jobs.add(running_job_id)
            if duplicate_run_ids:
                now_repair = _utc_now()
                placeholders = ", ".join("?" for _ in duplicate_run_ids)
                conn.execute(
                    f"""
                    UPDATE job_runs
                    SET status = 'failed',
                        finished_at = COALESCE(finished_at, ?),
                        error = CASE
                            WHEN COALESCE(error, '') = '' THEN 'duplicate_running_run_repaired'
                            ELSE error
                        END
                    WHERE id IN ({placeholders}) AND status = 'running'
                    """,
                    (now_repair, *duplicate_run_ids),
                )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_job_runs_one_running
                    ON job_runs(job_id) WHERE status = 'running'
                """
            )
            msg_cols = {r["name"] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            if "reasoning_content" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN reasoning_content TEXT NOT NULL DEFAULT ''")
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_sessions_listing
                    ON sessions(is_archived, is_pinned, updated_at)
                """
            )

    def create_session(
        self,
        workspace: str,
        title: str | None = None,
        sandbox_mode: str = "local",
        provider: str = "openai",
        model: str = "",
        provider_id: str = "",
        parent_session_id: str | None = None,
        forked_from_seq: int | None = None,
    ) -> dict[str, Any]:
        session_id = uuid.uuid4().hex[:12]
        now = _utc_now()
        resolved_workspace = str(Path(workspace).resolve())
        session_title = title or f"Session {session_id[:6]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (
                    id, title, workspace, sandbox_mode, provider, provider_id, model,
                    parent_session_id, forked_from_seq, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    session_title,
                    resolved_workspace,
                    sandbox_mode,
                    provider,
                    provider_id or "",
                    model or "",
                    parent_session_id,
                    forked_from_seq,
                    now,
                    now,
                ),
            )
        return self.get_session(session_id)  # type: ignore[return-value]

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE id = ?", (session_id,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["is_pinned"] = bool(d.get("is_pinned", 0))
        d["is_archived"] = bool(d.get("is_archived", 0))
        raw_todos = d.pop("todos_json", "[]")
        try:
            d["todos"] = json.loads(raw_todos) if raw_todos else []
        except (TypeError, json.JSONDecodeError):
            d["todos"] = []
        return d

    def prefix_state(self, sid: str) -> tuple[dict, dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT state_json,request_json FROM session_prefix WHERE session_id=?",
                               (sid,)).fetchone()
        if not row:
            return {}, {}
        return json.loads(row[0]), json.loads(row[1])

    def save_prefix(self, sid: str, state: dict) -> None:
        with self._connect() as conn:
            conn.execute("""
                INSERT INTO session_prefix(session_id,state_json) VALUES (?,?)
                ON CONFLICT(session_id) DO UPDATE SET state_json=excluded.state_json
            """, (sid, json.dumps(state, ensure_ascii=False)))

    def save_request_signature(self, sid: str, signature: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO session_prefix(session_id, state_json, request_json) VALUES (?, '{}', ?)
                ON CONFLICT(session_id) DO UPDATE SET request_json=excluded.request_json
                """,
                (sid, json.dumps(signature, ensure_ascii=False)),
            )

    def get_todos(self, session_id: str) -> list[dict[str, Any]]:
        session = self.get_session(session_id)
        if not session:
            return []
        return list(session.get("todos") or [])

    def set_todos(self, session_id: str, todos: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        valid_statuses = {"pending", "in_progress", "completed"}
        for idx, item in enumerate(todos, start=1):
            if not isinstance(item, dict):
                continue
            content = str(item.get("content", "")).strip()
            if not content:
                continue
            status = str(item.get("status", "pending")).strip().lower()
            if status not in valid_statuses:
                status = "pending"
            todo_id = str(item.get("id") or f"t{idx}").strip()
            task: dict[str, Any] = {"id": todo_id, "content": content, "status": status}
            if "depends_on" in item:
                task["depends_on"] = item["depends_on"]
            normalized.append(task)
        validate_dependencies(normalized)
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET todos_json = ? WHERE id = ?",
                (json.dumps(normalized, ensure_ascii=False), session_id),
            )
            conn.execute("""
                INSERT OR REPLACE INTO todo_history
                SELECT ?, COALESCE(MAX(seq),0), ? FROM messages WHERE session_id=?
            """, (session_id, json.dumps(normalized, ensure_ascii=False), session_id))
        return normalized

    @staticmethod
    def _todos_at(conn, session_id, seq):
        row = conn.execute(
            "SELECT todos_json FROM todo_history WHERE session_id=? AND seq<=? ORDER BY seq DESC LIMIT 1",
            (session_id, seq),
        ).fetchone()
        return row[0] if row else "[]"

    def queue_prompt(self, sid: str, prompt: str) -> int:
        with self._connect(immediate=True) as conn:
            return conn.execute("INSERT INTO prompt_queue(session_id,prompt) VALUES (?,?)", (sid, prompt)).lastrowid

    def queued_prompts(self, sid: str) -> list[dict]:
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id,prompt FROM prompt_queue WHERE session_id=? AND draft=0 ORDER BY id", (sid,)
            )]

    def drafts(self, sid: str) -> list[dict]:
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id,prompt FROM prompt_queue WHERE session_id=? AND draft=1 ORDER BY id", (sid,)
            )]

    def save_draft(self, sid: str, prompt: str) -> int:
        clean = prompt.strip()
        if not clean:
            raise ValueError("草稿内容不能为空")
        with self._connect(immediate=True) as conn:
            return conn.execute(
                "INSERT INTO prompt_queue(session_id,prompt,draft) VALUES (?,?,1)",
                (sid, clean),
            ).lastrowid

    def dequeue(self, sid: str, item: int) -> bool:
        with self._connect() as conn:
            return bool(conn.execute("DELETE FROM prompt_queue WHERE session_id=? AND id=?", (sid, item)).rowcount)

    def begin_run(self, sid: str, rid: str, prompt: str, queue_id: int | None = None) -> None:
        with self._connect(immediate=True) as conn:
            if queue_id is not None and not conn.execute(
                "DELETE FROM prompt_queue WHERE session_id=? AND id=? AND prompt=? AND draft=0", (sid, queue_id, prompt)
            ).rowcount:
                raise ValueError("该排队消息已取消或已发送")
            conn.execute("""
                INSERT OR REPLACE INTO run_progress(session_id,run_id,phase,step,tool,prompt,updated_at)
                VALUES (?,?,'starting',0,'',?,?)
            """, (sid, rid, prompt, _utc_now()))

    def record_progress(self, sid: str, rid: str, phase: str, step: int, tool="", acceptance="", revision="") -> None:
        with self._connect() as conn:
            conn.execute("""
                UPDATE run_progress SET phase=?,step=?,tool=?,acceptance=?,revision=?,updated_at=?
                WHERE session_id=? AND run_id=?
            """, (phase, step, tool, acceptance, revision, _utc_now(), sid, rid))

    def run_progress(self, sid: str, active_id: str | None = None) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM run_progress WHERE session_id=?", (sid,)).fetchone()
        if not row:
            return None
        data = dict(row)
        unfinished = data["phase"] in ("starting", "step_started", "tool_call_requested",
                                       "approval_required", "approval_resolved", "tool_result",
                                       "post_hook_result")
        data["interrupted"] = unfinished and data["run_id"] != active_id
        return data

    # ==================== APPROVAL REQUEST AUDIT (v0.55 R3) ====================

    def record_approval_request(
        self,
        *,
        approval_id: str,
        session_id: str,
        run_id: str,
        step: int,
        tool_name: str,
        arguments: dict[str, Any],
        reason: str,
        risk_level: str = "medium",
        tool_call_id: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO approval_requests(
                    id, session_id, run_id, step, tool_call_id, tool_name,
                    arguments_json, reason, risk_level, status, comment, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', ?, NULL)
                """,
                (
                    approval_id,
                    session_id,
                    run_id,
                    step,
                    tool_call_id,
                    tool_name,
                    json.dumps(arguments, ensure_ascii=False),
                    reason,
                    risk_level,
                    now,
                ),
            )
        return self.get_approval_request(approval_id) or {}

    def update_approval_status(
        self,
        approval_id: str,
        status: str,
        comment: str = "",
    ) -> bool:
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE approval_requests
                SET status = ?, comment = ?, resolved_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (status, comment, now, approval_id),
            )
            return cur.rowcount > 0

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        raw_args = d.pop("arguments_json", "{}")
        try:
            d["arguments"] = json.loads(raw_args) if raw_args else {}
        except ValueError:
            d["arguments"] = {}
        return d

    def get_approval_request(self, approval_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_approval(row) if row else None

    def list_approval_requests(
        self,
        session_id: str,
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if run_id is not None:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE session_id = ? AND run_id = ? ORDER BY created_at ASC",
                    (session_id, run_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE session_id = ? ORDER BY created_at ASC",
                    (session_id,),
                ).fetchall()
        return [self._row_to_approval(r) for r in rows]

    def expire_orphaned_approvals(
        self,
        *,
        session_id: str | None = None,
        active_run_ids: tuple[str, ...] | set[str] | list[str] = (),
    ) -> list[dict[str, Any]]:
        """Mark persisted pending approvals from dead/non-active runs as `expired`."""
        active_set = {str(r) for r in active_run_ids if r}
        now = _utc_now()
        expired: list[dict[str, Any]] = []
        with self._connect(immediate=True) as conn:
            if session_id:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE session_id = ? AND status = 'pending'",
                    (session_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE status = 'pending'",
                ).fetchall()
            for row in rows:
                if row["run_id"] in active_set:
                    continue
                conn.execute(
                    """
                    UPDATE approval_requests
                    SET status = 'expired', comment = '进程中断，旧审批已失效', resolved_at = ?
                    WHERE id = ? AND status = 'pending'
                    """,
                    (now, row["id"]),
                )
                item = self._row_to_approval(row)
                item["status"] = "expired"
                item["comment"] = "进程中断，旧审批已失效"
                item["resolved_at"] = now
                expired.append(item)
        return expired

    def update_session(
        self,
        session_id: str,
        *,
        provider: str | None = None,
        provider_id: str | None = None,
        model: str | None = None,
        sandbox_mode: str | None = None,
        title: str | None = None,
        is_pinned: bool | None = None,
        is_archived: bool | None = None,
    ) -> dict[str, Any] | None:
        sets: list[str] = []
        params: list[Any] = []
        if provider is not None:
            sets.append("provider = ?")
            params.append(provider)
        if provider_id is not None:
            sets.append("provider_id = ?")
            params.append(provider_id)
        if model is not None:
            sets.append("model = ?")
            params.append(model)
        if sandbox_mode is not None:
            sets.append("sandbox_mode = ?")
            params.append(sandbox_mode)
        if title is not None:
            sets.append("title = ?")
            params.append(title)
        if is_archived is not None:
            archived_int = int(bool(is_archived))
            sets.append("is_archived = ?")
            params.append(archived_int)
            if archived_int:
                sets.append("is_pinned = 0")
            elif is_pinned is not None:
                sets.append("is_pinned = ?")
                params.append(int(bool(is_pinned)))
        elif is_pinned is not None:
            sets.append("is_pinned = CASE WHEN is_archived != 0 THEN 0 ELSE ? END")
            params.append(int(bool(is_pinned)))

        # Toggling pin/archive alone should preserve chronological ordering among peers
        metadata_only = (
            provider is None
            and provider_id is None
            and model is None
            and sandbox_mode is None
            and title is None
        )
        if not metadata_only:
            sets.append("updated_at = ?")
            params.append(_utc_now())

        with self._connect(immediate=True) as conn:
            if not sets:
                exists = conn.execute("SELECT 1 FROM sessions WHERE id = ?", (session_id,)).fetchone()
                if not exists:
                    return None
            else:
                params.append(session_id)
                cur = conn.execute(
                    f"UPDATE sessions SET {', '.join(sets)} WHERE id = ?",
                    params,
                )
                if cur.rowcount == 0:
                    return None
        return self.get_session(session_id)

    def delete_session(self, session_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
            return cur.rowcount > 0

    def list_sessions(self, include_archived: bool = False) -> list[dict[str, Any]]:
        where = "" if include_archived else "WHERE s.is_archived = 0"
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT s.*,
                       (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id) AS message_count,
                       (SELECT COALESCE(SUM(t.prompt_tokens + t.completion_tokens), 0)
                        FROM traces t WHERE t.session_id = s.id) AS total_tokens
                FROM sessions s
                {where}
                ORDER BY s.is_archived ASC, s.is_pinned DESC, s.updated_at DESC
                """
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["is_pinned"] = bool(d.get("is_pinned", 0))
            d["is_archived"] = bool(d.get("is_archived", 0))
            out.append(d)
        return out

    def search_sessions(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        """Search across both session titles and full message bodies in SQLite."""
        q = query.strip()
        if not q:
            return []
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.*,
                       (SELECT m.content FROM messages m
                        WHERE m.session_id = s.id AND m.content LIKE ? ESCAPE '\\'
                        ORDER BY m.seq DESC LIMIT 1) AS matched_content,
                       (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id) AS message_count
                FROM sessions s
                WHERE s.title LIKE ? ESCAPE '\\'
                   OR EXISTS (
                       SELECT 1 FROM messages m
                       WHERE m.session_id = s.id AND m.content LIKE ? ESCAPE '\\'
                   )
                ORDER BY s.is_archived ASC, s.is_pinned DESC, s.updated_at DESC
                LIMIT ?
                """,
                (like, like, like, max(1, min(50, limit))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        low_q = q.lower()
        for r in rows:
            d = dict(r)
            d["is_pinned"] = bool(d.get("is_pinned", 0))
            d["is_archived"] = bool(d.get("is_archived", 0))
            d.pop("todos_json", None)
            mc = str(d.pop("matched_content", "") or "")
            snippet = ""
            if mc:
                idx = mc.lower().find(low_q)
                if idx >= 0:
                    start = max(0, idx - 24)
                    end = min(len(mc), idx + len(q) + 48)
                    raw_s = mc[start:end].replace("\n", " ").replace("`", "").replace("**", "").strip()
                    snippet = ("…" if start > 0 else "") + raw_s + ("…" if end < len(mc) else "")
            d["match_snippet"] = snippet
            out.append(d)
        return out

    def append_message(
        self,
        session_id: str,
        role: str,
        content: str = "",
        tool_calls: list[dict[str, Any]] | None = None,
        tool_call_id: str | None = None,
        name: str | None = None,
        reasoning_content: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        tool_calls_json = json.dumps(tool_calls, ensure_ascii=False) if tool_calls else None
        reasoning = reasoning_content or ""
        with self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM messages WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            next_seq = int(row["max_seq"]) + 1
            cur = conn.execute(
                """
                INSERT INTO messages (
                    session_id, seq, role, content, reasoning_content, tool_calls_json,
                    tool_call_id, name, is_compacted, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    session_id,
                    next_seq,
                    role,
                    content,
                    reasoning,
                    tool_calls_json,
                    tool_call_id,
                    name,
                    now,
                ),
            )
            conn.execute(
                "UPDATE sessions SET updated_at = ? WHERE id = ?",
                (now, session_id),
            )
            msg_id = cur.lastrowid
        return {
            "id": msg_id,
            "session_id": session_id,
            "seq": next_seq,
            "role": role,
            "content": content,
            "reasoning_content": reasoning,
            "tool_calls": tool_calls,
            "tool_call_id": tool_call_id,
            "name": name,
            "is_compacted": False,
            "created_at": now,
        }

    def get_messages(
        self, session_id: str, include_compacted: bool = True
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM messages WHERE session_id = ?"
        if not include_compacted:
            query += " AND is_compacted = 0"
        query += " ORDER BY seq ASC"
        with self._connect() as conn:
            rows = conn.execute(query, (session_id,)).fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            raw_tc = item.pop("tool_calls_json", None)
            if raw_tc:
                try:
                    item["tool_calls"] = json.loads(raw_tc)
                except (TypeError, json.JSONDecodeError):
                    item["tool_calls"] = None
            else:
                item["tool_calls"] = None
            item["reasoning_content"] = str(item.get("reasoning_content") or "")
            item["is_compacted"] = bool(item["is_compacted"])
            result.append(item)
        return result

    def archived_requests(self, session_id: str, through: int) -> list[dict[str, Any]]:
        """Bound the task snapshot independently of the number of compactions."""
        with self._connect() as conn:
            query = """
                SELECT seq, substr(content, 1, CASE WHEN length(content) > 1400 THEN 1000 ELSE 1400 END) AS head,
                       CASE WHEN length(content) > 1400 THEN substr(content, -400) ELSE '' END AS tail
                FROM messages WHERE session_id = ? AND seq <= ? AND role = 'user'
                AND COALESCE(name, '') NOT IN (
                    'scoped_rules', 'stuck_guard', 'step_budget_guard',
                    'failure_reflexion', 'continuation', 'stop_gate', 'mode_switch'
                )
                AND content NOT LIKE '[Stop Completion Gate Blocked%'
                AND content NOT LIKE 'Output limit reached. Continue exactly%'
            """
            first = conn.execute(query + " ORDER BY seq LIMIT 1", (session_id, through)).fetchall()
            recent = conn.execute(query + " ORDER BY seq DESC LIMIT 6", (session_id, through)).fetchall()
        selected = {row["seq"]: dict(row) for row in [*first, *recent]}
        return [selected[k] for k in sorted(selected)]

    def commit_compaction(self, session_id: str, older: list[dict[str, Any]], summary: str) -> None:
        """Archive exactly the inspected rows and publish their replacement atomically."""
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            for start in range(0, len(older), 400):
                ids = [m["id"] for m in older[start:start + 400]]
                marks = ",".join("?" for _ in ids)
                cur = conn.execute(
                    f"UPDATE messages SET is_compacted = 1 WHERE session_id = ? "
                    f"AND is_compacted = 0 AND id IN ({marks})", [session_id, *ids],
                )
                if cur.rowcount != len(ids):
                    raise ValueError("History changed during compaction. Refresh and try again.")
            conn.execute(
                """INSERT INTO messages (session_id, seq, role, content, name, created_at)
                   SELECT ?, COALESCE(MAX(seq), 0) + 1, 'system', ?, 'context_compaction', ?
                   FROM messages WHERE session_id = ?""",
                (session_id, summary, now, session_id),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))

    @staticmethod
    def _restore_before_summary(conn: sqlite3.Connection, session_id: str) -> bool:
        """A historical cut may discard the only live summary. Restore original turns then."""
        cur = conn.execute(
            """UPDATE messages SET is_compacted = 0
               WHERE session_id = ? AND is_compacted = 1
               AND NOT (role = 'system' AND COALESCE(name, '') = 'context_compaction')
               AND NOT EXISTS (
                   SELECT 1 FROM messages WHERE session_id = ? AND is_compacted = 0
                   AND role = 'system' AND name = 'context_compaction'
               )""", (session_id, session_id),
        )
        return cur.rowcount > 0

    @staticmethod
    def _slice_prefix_state(
        conn: sqlite3.Connection,
        src_sid: str,
        dst_sid: str,
        cutoff: int,
        *,
        restored_compacted: bool = False,
        preserve_request: bool = False,
    ) -> None:
        """Preserve immutable KV-cache prefix metadata across rewind/fork while pruning post-cutoff state."""
        if cutoff == 0:
            conn.execute("DELETE FROM session_prefix WHERE session_id = ?", (dst_sid,))
            return
        row = conn.execute(
            "SELECT state_json, request_json FROM session_prefix WHERE session_id = ?",
            (src_sid,),
        ).fetchone()
        if not row:
            return
        try:
            raw_state = json.loads(row["state_json"]) if row["state_json"] else {}
        except (TypeError, json.JSONDecodeError):
            raw_state = {}

        next_request_json = "{}"
        if preserve_request and isinstance(row["request_json"], str) and row["request_json"].strip():
            try:
                parsed_req = json.loads(row["request_json"])
                if isinstance(parsed_req, dict):
                    next_request_json = row["request_json"]
            except (TypeError, json.JSONDecodeError):
                next_request_json = "{}"

        if not isinstance(raw_state, dict) or not raw_state:
            if preserve_request and next_request_json != "{}":
                conn.execute(
                    """
                    INSERT INTO session_prefix(session_id, state_json, request_json)
                    VALUES (?, '{}', ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        state_json = excluded.state_json,
                        request_json = excluded.request_json
                    """,
                    (dst_sid, next_request_json),
                )
            elif dst_sid == src_sid:
                conn.execute("DELETE FROM session_prefix WHERE session_id = ?", (dst_sid,))
            return

        active_rows = conn.execute(
            "SELECT seq, role, name FROM messages WHERE session_id = ? AND is_compacted = 0 ORDER BY seq ASC",
            (dst_sid,),
        ).fetchall()
        active_seq_ints = [int(r["seq"]) for r in active_rows]
        active_seqs = {str(seq) for seq in active_seq_ints}

        sliced_state: dict[str, Any] = dict(raw_state)

        if "updates" in sliced_state:
            raw_updates = sliced_state.get("updates")
            if isinstance(raw_updates, dict):
                sliced_state["updates"] = {
                    str(k): v for k, v in raw_updates.items() if str(k) in active_seqs
                }
            else:
                sliced_state["updates"] = {}

        if "turn_attachments" in sliced_state:
            raw_attachments = sliced_state.get("turn_attachments")
            if isinstance(raw_attachments, dict):
                sliced_state["turn_attachments"] = {
                    str(k): v for k, v in raw_attachments.items() if str(k) in active_seqs
                }
            else:
                sliced_state["turn_attachments"] = {}

        sliced_state["summary"] = next(
            (int(r["seq"]) for r in active_rows if r["role"] == "system" and r["name"] == "context_compaction"),
            None,
        )

        if "pruned_through_seq" in sliced_state:
            raw_pruned = sliced_state.get("pruned_through_seq")
            if restored_compacted or isinstance(raw_pruned, bool) or not isinstance(raw_pruned, int):
                sliced_state.pop("pruned_through_seq", None)
            elif raw_pruned > cutoff:
                clamped = max((seq for seq in active_seq_ints if seq <= cutoff), default=None)
                if clamped is None:
                    sliced_state.pop("pruned_through_seq", None)
                else:
                    sliced_state["pruned_through_seq"] = clamped

        conn.execute(
            """
            INSERT INTO session_prefix(session_id, state_json, request_json)
            VALUES (?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                state_json = excluded.state_json,
                request_json = excluded.request_json
            """,
            (dst_sid, json.dumps(sliced_state, ensure_ascii=False), next_request_json),
        )

    def mark_messages_compacted(self, session_id: str, seqs: list[int]) -> None:
        if not seqs:
            return
        chunk_size = 400
        with self._connect(immediate=True) as conn:
            for start in range(0, len(seqs), chunk_size):
                chunk = seqs[start : start + chunk_size]
                placeholders = ",".join("?" for _ in chunk)
                conn.execute(
                    f"UPDATE messages SET is_compacted = 1 WHERE session_id = ? AND seq IN ({placeholders})",
                    [session_id, *chunk],
                )

    def rewind_session(self, session_id: str, up_to_seq: int) -> dict[str, Any]:
        """Truncate session history back to `up_to_seq` (0 clears all messages) for edit-resend / regenerate."""
        cutoff = max(0, int(up_to_seq))
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            existing = conn.execute(
                "SELECT 1 FROM sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if not existing:
                raise KeyError(f"Session '{session_id}' not found.")
            first_removed = conn.execute(
                "SELECT created_at FROM messages WHERE session_id = ? AND seq > ? ORDER BY seq ASC LIMIT 1",
                (session_id, cutoff),
            ).fetchone()
            cutoff_ts = str(first_removed["created_at"]) if first_removed else None
            last_kept = conn.execute(
                "SELECT created_at FROM messages WHERE session_id = ? AND seq <= ? ORDER BY seq DESC LIMIT 1",
                (session_id, cutoff),
            ).fetchone()
            last_kept_ts = str(last_kept["created_at"]) if last_kept else None
            cur_msg = conn.execute(
                "DELETE FROM messages WHERE session_id = ? AND seq > ?",
                (session_id, cutoff),
            )
            restored_compacted = self._restore_before_summary(conn, session_id)
            conn.execute("DELETE FROM todo_history WHERE session_id=? AND seq>?", (session_id, cutoff))
            conn.execute("UPDATE sessions SET todos_json=? WHERE id=?",
                         (self._todos_at(conn, session_id, cutoff), session_id))
            if cur_msg.rowcount or cutoff == 0 or restored_compacted:
                self._slice_prefix_state(
                    conn,
                    session_id,
                    session_id,
                    cutoff,
                    restored_compacted=restored_compacted,
                    preserve_request=False,
                )
            deleted_traces = 0
            deleted_approvals = 0
            if cutoff == 0:
                deleted_traces = conn.execute(
                    "DELETE FROM traces WHERE session_id = ?", (session_id,)
                ).rowcount
                deleted_approvals = conn.execute(
                    "DELETE FROM approval_requests WHERE session_id = ?", (session_id,)
                ).rowcount
            elif cutoff_ts:
                deleted_traces = conn.execute(
                    "DELETE FROM traces WHERE session_id = ? AND created_at >= ?",
                    (session_id, cutoff_ts),
                ).rowcount
                deleted_approvals = conn.execute(
                    "DELETE FROM approval_requests WHERE session_id = ? AND created_at >= ?",
                    (session_id, cutoff_ts),
                ).rowcount
            elif last_kept_ts:
                deleted_traces = conn.execute(
                    "DELETE FROM traces WHERE session_id = ? AND created_at > ?",
                    (session_id, last_kept_ts),
                ).rowcount
                deleted_approvals = conn.execute(
                    "DELETE FROM approval_requests WHERE session_id = ? AND created_at > ?",
                    (session_id, last_kept_ts),
                ).rowcount
            if cur_msg.rowcount or cutoff == 0 or deleted_traces or deleted_approvals:
                conn.execute("DELETE FROM run_progress WHERE session_id=?", (session_id,))
                conn.execute("UPDATE prompt_queue SET draft=1 WHERE session_id=?", (session_id,))
            conn.execute(
                "UPDATE sessions SET updated_at = ? WHERE id = ?",
                (now, session_id),
            )
        return {
            "session_id": session_id,
            "up_to_seq": cutoff,
            "deleted_messages": cur_msg.rowcount,
            "deleted_traces": deleted_traces,
            "deleted_approvals": deleted_approvals,
            "cutoff_timestamp": cutoff_ts,
        }

    def fork_session(
        self,
        source_session_id: str,
        up_to_seq: int | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        """Branch a session atomically from a specific message sequence number (time-travel debugging)."""
        new_id = uuid.uuid4().hex[:12]
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            src_row = conn.execute(
                "SELECT * FROM sessions WHERE id = ?", (source_session_id,)
            ).fetchone()
            if not src_row:
                raise KeyError(f"Session '{source_session_id}' not found.")
            source = dict(src_row)
            max_row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM messages WHERE session_id = ?",
                (source_session_id,),
            ).fetchone()
            source_max_seq = int(max_row["max_seq"]) if max_row else 0
            cutoff = source_max_seq if up_to_seq is None else max(0, int(up_to_seq))
            new_title = title or f"{source['title']} (fork@{cutoff})"
            conn.execute(
                """
                INSERT INTO sessions (
                    id, title, workspace, sandbox_mode, provider, provider_id, model,
                    parent_session_id, forked_from_seq, todos_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_id,
                    new_title,
                    source["workspace"],
                    source["sandbox_mode"],
                    source["provider"],
                    source.get("provider_id") or "",
                    source["model"],
                    source_session_id,
                    cutoff,
                    self._todos_at(conn, source_session_id, cutoff),
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO messages (
                    session_id, seq, role, content, reasoning_content, tool_calls_json,
                    tool_call_id, name, is_compacted, created_at
                )
                SELECT
                    ?, seq, role, content, reasoning_content, tool_calls_json,
                    tool_call_id, name, is_compacted, created_at
                FROM messages
                WHERE session_id = ? AND seq <= ?
                ORDER BY seq ASC
                """,
                (new_id, source_session_id, cutoff),
            )
            conn.execute("""
                INSERT INTO todo_history SELECT ?,seq,todos_json FROM todo_history
                WHERE session_id=? AND seq<=?
            """, (new_id, source_session_id, cutoff))
            restored_compacted = self._restore_before_summary(conn, new_id)
            full_history_fork = (up_to_seq is None or cutoff >= source_max_seq) and not restored_compacted
            self._slice_prefix_state(
                conn,
                source_session_id,
                new_id,
                cutoff,
                restored_compacted=restored_compacted,
                preserve_request=full_history_fork,
            )
        return self.get_session(new_id)  # type: ignore[return-value]

    def add_trace(
        self,
        session_id: str,
        run_id: str,
        step: int,
        kind: str,
        name: str,
        status: str,
        latency_ms: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        meta_json = json.dumps(metadata or {}, ensure_ascii=False)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO traces (
                    session_id, run_id, step, kind, name, status,
                    latency_ms, prompt_tokens, completion_tokens, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    run_id,
                    step,
                    kind,
                    name,
                    status,
                    latency_ms,
                    prompt_tokens,
                    completion_tokens,
                    meta_json,
                    now,
                ),
            )
            trace_id = cur.lastrowid
            if kind in {"llm", "subagent", "tool"}:
                self._bill_trace(conn, trace_id, "rates-v1")
        return {
            "id": trace_id,
            "session_id": session_id,
            "run_id": run_id,
            "step": step,
            "kind": kind,
            "name": name,
            "status": status,
            "latency_ms": latency_ms,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "metadata": metadata or {},
            "created_at": now,
        }

    def get_traces(self, session_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM traces WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
        traces: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            raw_meta = item.pop("metadata_json", "{}") or "{}"
            try:
                parsed_meta = json.loads(raw_meta)
                item["metadata"] = parsed_meta if isinstance(parsed_meta, dict) else {}
            except (TypeError, json.JSONDecodeError):
                item["metadata"] = {}
            traces.append(item)
        return traces

    @staticmethod
    def _bill_trace(conn: sqlite3.Connection, trace_id: int, price_revision: str) -> None:
        """Append minimal usage in the same transaction as the trace, without conversation text."""
        row = conn.execute("""
            SELECT t.*, s.model FROM traces t JOIN sessions s ON t.session_id=s.id WHERE t.id=?
        """, (trace_id,)).fetchone()
        if row and (entry := SessionStore._usage_entry(row)):
            conn.execute("""
                INSERT INTO usage_ledger (trace_id,kind,model,calls,prompt_tokens,completion_tokens,
                    cached_tokens,cost_usd,price_revision,created_at,cache_reported,cache_warm)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """, (trace_id, row["kind"], entry["model"], entry["calls"], row["prompt_tokens"],
                  row["completion_tokens"], entry["cached_tokens"], entry["cost_usd"],
                  price_revision, row["created_at"], int(entry["cache_prompt_tokens"] > 0),
                  int(entry["warm_total_tokens"] > 0)))

    @staticmethod
    def _usage_entry(row: sqlite3.Row) -> dict | None:
        legacy = row["kind"] == "subagent"
        if legacy and not (row["prompt_tokens"] or row["completion_tokens"]):
            return None  # aggregate parent of an already billed child call
        try:
            meta = json.loads(row["metadata_json"])
        except (ValueError, TypeError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}

        def number(key: str) -> float:
            try:
                value = float(meta.get(key) or 0)
                return value if math.isfinite(value) and 0 <= value < 2**63 else 0
            except (TypeError, ValueError, OverflowError):
                return 0

        tool = row["kind"] == "tool"
        model = "legacy-subagent" if legacy else str(meta.get("model") or row["model"] or "unknown")
        prefix = "subagent_" if legacy else ""
        prompt = row["prompt_tokens"]
        hits = int(number(prefix + "cached_tokens"))
        known = not tool and meta.get("cache_reported", prefix + "cached_tokens" in meta) and 0 <= hits <= prompt
        warm = meta.get("cache_warm") is True
        return dict(model="" if tool else model, calls=(int(number("subagent_steps")) or 1) if legacy else 1,
                    tokens=row["prompt_tokens"] + row["completion_tokens"],
                    prompt_tokens=prompt, cached_tokens=hits if known else 0,
                    cache_prompt_tokens=prompt if known else 0,
                    warm_prompt_tokens=prompt if warm and known else 0,
                    warm_cached_tokens=hits if warm and known else 0,
                    warm_total_tokens=prompt if warm else 0,
                    cost_usd=0 if tool else number(prefix + "cost_usd"))

    @staticmethod
    def _summarize_calls(conn: sqlite3.Connection, session_id: str | None = None) -> dict[str, Any]:
        if session_id:
            # Session stats follow visible traces, even after a global counter reset.
            grouped = {}
            legacy = 0
            for row in conn.execute("""
                SELECT t.kind,t.prompt_tokens,t.completion_tokens,t.metadata_json,s.model
                FROM traces t JOIN sessions s ON t.session_id=s.id
                WHERE t.session_id=? AND t.kind IN ('llm','subagent')
            """, (session_id,)):
                entry = SessionStore._usage_entry(row)
                if not entry:
                    continue
                legacy += int(row["kind"] == "subagent")
                bucket = grouped.setdefault(entry["model"], dict.fromkeys(entry, 0))
                bucket["model"] = entry["model"]
                for key in entry.keys() - {"model"}:
                    bucket[key] += entry[key]
                bucket["cost_usd"] = round(bucket["cost_usd"], 6)
            buckets = sorted(grouped.values(), key=lambda b: b["tokens"], reverse=True)
        else:
            rows = conn.execute("""
                SELECT model,SUM(calls) calls,SUM(prompt_tokens+completion_tokens) tokens,
                       SUM(cached_tokens) cached_tokens,ROUND(SUM(cost_usd),6) cost_usd,
                       SUM(prompt_tokens) prompt_tokens,
                       SUM(prompt_tokens*cache_reported) cache_prompt_tokens,
                       SUM(prompt_tokens*cache_warm) warm_total_tokens,
                       SUM(prompt_tokens*cache_warm*cache_reported) warm_prompt_tokens,
                SUM(cached_tokens*cache_warm) warm_cached_tokens,
                SUM(kind='subagent') legacy
                FROM usage_ledger
                WHERE kind!='tool' AND COALESCE(hidden_at, '') = ''
                GROUP BY model ORDER BY tokens DESC
            """)
            buckets = [dict(r) for r in rows]
            legacy = sum(b.pop("legacy") for b in buckets)
        totals = {key: sum(b[key] for b in buckets) for key in (
            "prompt_tokens", "cached_tokens", "cache_prompt_tokens", "warm_total_tokens",
            "warm_prompt_tokens", "warm_cached_tokens",
        )}
        for stats in [*buckets, totals]:
            stats["cache_hit_rate"] = _cache_rate(stats["cached_tokens"], stats["cache_prompt_tokens"])
            stats["cache_coverage"] = _cache_rate(stats["cache_prompt_tokens"], stats["prompt_tokens"])
            stats["warm_cache_hit_rate"] = _cache_rate(stats["warm_cached_tokens"], stats["warm_prompt_tokens"])
            stats["warm_cache_coverage"] = _cache_rate(stats["warm_prompt_tokens"], stats["warm_total_tokens"])
        totals.pop("prompt_tokens")
        return dict(llm_calls=sum(b["calls"] for b in buckets), **totals,
                    estimated_cost_usd=round(sum(b["cost_usd"] for b in buckets), 6),
                    legacy_subagent_spans=legacy, by_model=buckets)

    def get_observability_overview(
        self,
        *,
        days: int = 30,
        workspace: str | Path | None = None,
    ) -> dict[str, Any]:
        """Aggregate KV-cache, compaction, review/self-heal, handoff, memory and cost metrics."""

        def _num(val: Any) -> float:
            try:
                f = float(val or 0.0)
                return f if math.isfinite(f) else 0.0
            except (TypeError, ValueError, OverflowError):
                return 0.0

        def _meta_dict(raw: Any) -> dict[str, Any]:
            try:
                data = json.loads(raw or "{}")
                return data if isinstance(data, dict) else {}
            except (ValueError, TypeError):
                return {}

        window_days = max(1, min(365, int(days or 30)))
        now_dt = datetime.now(timezone.utc)
        cutoff_iso = (now_dt - timedelta(days=window_days)).isoformat()
        ws_raw = str(workspace).strip() if workspace is not None else ""
        ws_key = _episodic_workspace_key(ws_raw) if ws_raw else ""

        def _empty_overview(total_sessions: int, active_sessions: int) -> dict[str, Any]:
            return {
                "window_days": window_days,
                "workspace": ws_raw,
                "generated_at": now_dt.isoformat(),
                "sessions": {"total": total_sessions, "active_in_window": active_sessions},
                "cache": {
                    "total_calls": 0,
                    "warm_calls": 0,
                    "total_prompt_tokens": 0,
                    "total_cached_tokens": 0,
                    "total_completion_tokens": 0,
                    "cache_reported_prompt_tokens": 0,
                    "warm_prompt_tokens": 0,
                    "warm_cached_tokens": 0,
                    "overall_cache_hit_rate": 0.0,
                    "warm_cache_hit_rate": 0.0,
                    "prefix_bust_counts": {
                        "system": 0, "workspace": 0, "tools": 0, "route": 0, "history": 0,
                    },
                    "by_model": [],
                },
                "compaction": {
                    "total_events": 0,
                    "semantic_count": 0,
                    "rule_fallback_count": 0,
                    "avg_reduction_ratio": 0.0,
                },
                "reviews": {
                    "total_reviews": 0,
                    "approve_count": 0,
                    "request_changes_count": 0,
                    "comment_count": 0,
                    "blocking_rate": 0.0,
                    "self_heal_runs": 0,
                    "self_heal_converged": 0,
                    "self_heal_convergence_rate": 0.0,
                },
                "handoffs": {
                    "total": 0,
                    "pending": 0,
                    "adopted": 0,
                    "undone": 0,
                    "rejected": 0,
                    "verified_count": 0,
                },
                "episodic_memory": {
                    "total_items": 0,
                    "total_hits": 0,
                    "top_memories": [],
                },
                "cost": {"total_cost_usd": 0.0, "daily_series": []},
            }

        with self._connect() as conn:
            sess_rows = conn.execute(
                "SELECT id, workspace, created_at, updated_at FROM sessions"
            ).fetchall()
            if ws_key:
                matched_sessions = [
                    r for r in sess_rows if _episodic_workspace_key(str(r["workspace"])) == ws_key
                ]
            else:
                matched_sessions = list(sess_rows)
            sess_ids = [str(r["id"]) for r in matched_sessions]
            active_sessions = sum(
                1 for r in matched_sessions if str(r["updated_at"] or "") >= cutoff_iso
            )

            # Episodic memory stock is workspace-scoped (long-lived across windows).
            if ws_key:
                agg_row = conn.execute(
                    "SELECT COUNT(*) AS n, COALESCE(SUM(hit_count), 0) AS h "
                    "FROM episodic_memories WHERE workspace_key = ?",
                    (ws_key,),
                ).fetchone()
                top_rows = conn.execute(
                    "SELECT id, title, category, hit_count, last_used_at FROM episodic_memories "
                    "WHERE workspace_key = ? ORDER BY hit_count DESC, updated_at DESC LIMIT 10",
                    (ws_key,),
                ).fetchall()
            else:
                agg_row = conn.execute(
                    "SELECT COUNT(*) AS n, COALESCE(SUM(hit_count), 0) AS h FROM episodic_memories"
                ).fetchone()
                top_rows = conn.execute(
                    "SELECT id, title, category, hit_count, last_used_at FROM episodic_memories "
                    "ORDER BY hit_count DESC, updated_at DESC LIMIT 10"
                ).fetchall()
            mem_total_items = int(agg_row["n"] or 0)
            mem_total_hits = int(agg_row["h"] or 0)
            top_memories = [
                {
                    "id": str(r["id"]),
                    "title": str(r["title"] or ""),
                    "category": str(r["category"] or ""),
                    "hit_count": int(r["hit_count"] or 0),
                    "last_used_at": r["last_used_at"],
                }
                for r in top_rows
            ]

            if ws_key and not sess_ids:
                out = _empty_overview(0, 0)
                out["episodic_memory"] = {
                    "total_items": mem_total_items,
                    "total_hits": mem_total_hits,
                    "top_memories": top_memories,
                }
                return out

            usage_cols = (
                "u.kind, u.model, u.calls, u.prompt_tokens, u.completion_tokens, "
                "u.cached_tokens, u.cost_usd, u.cache_reported, u.cache_warm, u.created_at"
            )
            usage_rows: list[sqlite3.Row] = []
            trace_rows: list[sqlite3.Row] = []
            review_rows: list[sqlite3.Row] = []
            handoff_rows: list[sqlite3.Row] = []

            if ws_key:
                for batch in _chunked(sess_ids, 400):
                    placeholders = ",".join("?" for _ in batch)
                    params = (*batch, cutoff_iso)
                    usage_rows.extend(
                        conn.execute(
                            f"SELECT {usage_cols} FROM usage_ledger u "
                            "JOIN traces t ON t.id = u.trace_id "
                            f"WHERE t.session_id IN ({placeholders}) "
                            "AND COALESCE(u.kind, '') != 'tool' "
                            "AND COALESCE(u.hidden_at, '') = '' AND u.created_at >= ?",
                            params,
                        ).fetchall()
                    )
                    trace_rows.extend(
                        conn.execute(
                            "SELECT kind, name, metadata_json, created_at FROM traces "
                            f"WHERE session_id IN ({placeholders}) AND created_at >= ? "
                            "AND kind IN ('llm', 'compaction', 'pipeline')",
                            params,
                        ).fetchall()
                    )
                    review_rows.extend(
                        conn.execute(
                            "SELECT verdict, created_at FROM code_reviews "
                            f"WHERE session_id IN ({placeholders}) AND created_at >= ?",
                            params,
                        ).fetchall()
                    )
                    handoff_rows.extend(
                        conn.execute(
                            "SELECT status, acceptance_status, created_at FROM worker_handoffs "
                            f"WHERE session_id IN ({placeholders}) AND created_at >= ?",
                            params,
                        ).fetchall()
                    )
            else:
                usage_rows = conn.execute(
                    f"SELECT {usage_cols} FROM usage_ledger u "
                    "WHERE COALESCE(u.kind, '') != 'tool' "
                    "AND COALESCE(u.hidden_at, '') = '' AND u.created_at >= ?",
                    (cutoff_iso,),
                ).fetchall()
                trace_rows = conn.execute(
                    "SELECT kind, name, metadata_json, created_at FROM traces "
                    "WHERE created_at >= ? AND kind IN ('llm', 'compaction', 'pipeline')",
                    (cutoff_iso,),
                ).fetchall()
                review_rows = conn.execute(
                    "SELECT verdict, created_at FROM code_reviews WHERE created_at >= ?",
                    (cutoff_iso,),
                ).fetchall()
                handoff_rows = conn.execute(
                    "SELECT status, acceptance_status, created_at FROM worker_handoffs WHERE created_at >= ?",
                    (cutoff_iso,),
                ).fetchall()

        llm_usage = [
            r for r in usage_rows
            if str(r["kind"] or "") != "tool" and str(r["created_at"] or "") >= cutoff_iso
        ]

        def _sum(rows: list[Any], col: str) -> int:
            return sum(int(r[col] or 0) for r in rows)

        def _round4(num: float, den: float) -> float:
            return round(num / den, 4) if den > 0 else 0.0

        rep_rows = [r for r in llm_usage if int(r["cache_reported"] or 0) == 1]
        warm_rep_rows = [r for r in rep_rows if int(r["cache_warm"] or 0) == 1]
        warm_rows = [r for r in llm_usage if int(r["cache_warm"] or 0) == 1]

        total_calls = _sum(llm_usage, "calls")
        total_prompt = _sum(llm_usage, "prompt_tokens")
        total_cached = _sum(llm_usage, "cached_tokens")
        total_completion = _sum(llm_usage, "completion_tokens")
        rep_prompt = _sum(rep_rows, "prompt_tokens")
        rep_cached = _sum(rep_rows, "cached_tokens")
        warm_prompt = _sum(warm_rep_rows, "prompt_tokens")
        warm_cached = _sum(warm_rep_rows, "cached_tokens")

        by_model_acc: dict[str, dict[str, Any]] = {}
        for r in llm_usage:
            m_name = str(r["model"] or "unknown")
            b = by_model_acc.setdefault(m_name, {
                "model": m_name, "calls": 0, "prompt_tokens": 0, "completion_tokens": 0,
                "cached_tokens": 0, "_rep_prompt": 0, "_rep_cached": 0,
                "_warm_prompt": 0, "_warm_cached": 0, "cost_usd": 0.0,
            })
            calls_n = int(r["calls"] or 0)
            p_tok = int(r["prompt_tokens"] or 0)
            c_tok = int(r["cached_tokens"] or 0)
            b["calls"] += calls_n
            b["prompt_tokens"] += p_tok
            b["completion_tokens"] += int(r["completion_tokens"] or 0)
            b["cached_tokens"] += c_tok
            b["cost_usd"] += float(r["cost_usd"] or 0.0)
            if int(r["cache_reported"] or 0) == 1:
                b["_rep_prompt"] += p_tok
                b["_rep_cached"] += c_tok
                if int(r["cache_warm"] or 0) == 1:
                    b["_warm_prompt"] += p_tok
                    b["_warm_cached"] += c_tok

        by_model: list[dict[str, Any]] = []
        for b in by_model_acc.values():
            by_model.append({
                "model": b["model"],
                "calls": b["calls"],
                "prompt_tokens": b["prompt_tokens"],
                "completion_tokens": b["completion_tokens"],
                "cached_tokens": b["cached_tokens"],
                "hit_rate": _round4(b["_rep_cached"], b["_rep_prompt"]),
                "warm_hit_rate": _round4(b["_warm_cached"], b["_warm_prompt"]),
                "cost_usd": round(b["cost_usd"], 6),
            })
        by_model.sort(key=lambda x: (-x["prompt_tokens"], x["model"]))

        bust_keys = ("system", "workspace", "tools", "route", "history")
        prefix_bust = {k: 0 for k in bust_keys}
        comp_total = comp_semantic = comp_rule = 0
        reduction_sum = 0.0
        reduction_n = 0
        self_heal_runs = self_heal_converged = 0

        for tr in trace_rows:
            if str(tr["created_at"] or "") < cutoff_iso:
                continue
            kind = str(tr["kind"] or "")
            meta = _meta_dict(tr["metadata_json"])
            if kind == "llm":
                reason = str(meta.get("cache_reason") or "")
                if reason in prefix_bust:
                    prefix_bust[reason] += 1
            elif kind == "compaction":
                comp_total += 1
                mode = str(meta.get("compaction_mode") or "").lower()
                if "llm" in mode or "semantic" in mode:
                    comp_semantic += 1
                else:
                    comp_rule += 1
                before = _num(meta.get("before_tokens"))
                after = _num(meta.get("after_tokens"))
                if before > 0:
                    reduction_sum += max(0.0, (before - after) / before)
                    reduction_n += 1
            elif kind == "pipeline" and str(tr["name"] or "") == "review_self_heal":
                self_heal_runs += 1
                if meta.get("converged") is True:
                    self_heal_converged += 1

        daily_map: dict[str, dict[str, Any]] = {}
        total_cost = 0.0
        for r in llm_usage:
            day = str(r["created_at"] or "")[:10]
            if not day:
                continue
            entry = daily_map.setdefault(day, {
                "date": day, "calls": 0, "prompt_tokens": 0, "cached_tokens": 0,
                "completion_tokens": 0, "cost_usd": 0.0, "_rep_prompt": 0, "_rep_cached": 0,
            })
            p_tok = int(r["prompt_tokens"] or 0)
            c_tok = int(r["cached_tokens"] or 0)
            cost_v = float(r["cost_usd"] or 0.0)
            entry["calls"] += int(r["calls"] or 0)
            entry["prompt_tokens"] += p_tok
            entry["cached_tokens"] += c_tok
            entry["completion_tokens"] += int(r["completion_tokens"] or 0)
            entry["cost_usd"] += cost_v
            total_cost += cost_v
            if int(r["cache_reported"] or 0) == 1:
                entry["_rep_prompt"] += p_tok
                entry["_rep_cached"] += c_tok

        daily_series: list[dict[str, Any]] = []
        for day in sorted(daily_map.keys())[-window_days:]:
            e = daily_map[day]
            daily_series.append({
                "date": e["date"],
                "calls": e["calls"],
                "prompt_tokens": e["prompt_tokens"],
                "cached_tokens": e["cached_tokens"],
                "completion_tokens": e["completion_tokens"],
                "hit_rate": _round4(e["_rep_cached"], e["_rep_prompt"]),
                "cost_usd": round(e["cost_usd"], 6),
            })

        rev_window = [r for r in review_rows if str(r["created_at"] or "") >= cutoff_iso]
        approve_count = sum(1 for r in rev_window if str(r["verdict"]) == "approve")
        req_changes_count = sum(1 for r in rev_window if str(r["verdict"]) == "request_changes")
        comment_count = sum(1 for r in rev_window if str(r["verdict"]) == "comment")
        rev_total = len(rev_window)

        hand_window = [r for r in handoff_rows if str(r["created_at"] or "") >= cutoff_iso]
        status_counts = {"pending": 0, "adopted": 0, "undone": 0, "rejected": 0}
        verified_count = 0
        for h in hand_window:
            st = str(h["status"] or "")
            if st in status_counts:
                status_counts[st] += 1
            if str(h["acceptance_status"] or "") == "verified":
                verified_count += 1

        return {
            "window_days": window_days,
            "workspace": ws_raw,
            "generated_at": now_dt.isoformat(),
            "sessions": {
                "total": len(sess_ids) if ws_key else len(matched_sessions),
                "active_in_window": active_sessions,
            },
            "cache": {
                "total_calls": total_calls,
                "warm_calls": _sum(warm_rows, "calls"),
                "total_prompt_tokens": total_prompt,
                "total_cached_tokens": total_cached,
                "total_completion_tokens": total_completion,
                "cache_reported_prompt_tokens": rep_prompt,
                "warm_prompt_tokens": warm_prompt,
                "warm_cached_tokens": warm_cached,
                "overall_cache_hit_rate": _round4(rep_cached, rep_prompt),
                "warm_cache_hit_rate": _round4(warm_cached, warm_prompt),
                "prefix_bust_counts": prefix_bust,
                "by_model": by_model,
            },
            "compaction": {
                "total_events": comp_total,
                "semantic_count": comp_semantic,
                "rule_fallback_count": comp_rule,
                "avg_reduction_ratio": round(reduction_sum / reduction_n, 4) if reduction_n else 0.0,
            },
            "reviews": {
                "total_reviews": rev_total,
                "approve_count": approve_count,
                "request_changes_count": req_changes_count,
                "comment_count": comment_count,
                "blocking_rate": _round4(float(req_changes_count), float(rev_total)),
                "self_heal_runs": self_heal_runs,
                "self_heal_converged": self_heal_converged,
                "self_heal_convergence_rate": _round4(float(self_heal_converged), float(self_heal_runs)),
            },
            "handoffs": {
                "total": len(hand_window),
                "pending": status_counts["pending"],
                "adopted": status_counts["adopted"],
                "undone": status_counts["undone"],
                "rejected": status_counts["rejected"],
                "verified_count": verified_count,
            },
            "episodic_memory": {
                "total_items": mem_total_items,
                "total_hits": mem_total_hits,
                "top_memories": top_memories,
            },
            "cost": {
                "total_cost_usd": round(total_cost, 6),
                "daily_series": daily_series,
            },
        }

    @staticmethod
    def _resolve_tenant_daily_cost_usd(value: float | None) -> float:
        if value is not None:
            try:
                quota = float(value)
            except (TypeError, ValueError, OverflowError):
                return 0.0
            return quota if math.isfinite(quota) and quota > 0.0 else 0.0
        raw = str(os.environ.get("FORGE_TENANT_DAILY_COST_USD", "") or "").strip()
        if not raw:
            return 0.0
        try:
            quota = float(raw)
        except (TypeError, ValueError, OverflowError):
            return 0.0
        return quota if math.isfinite(quota) and quota > 0.0 else 0.0

    def _record_usage_audit(
        self,
        *,
        event_type: str,
        actor: str,
        outcome: str,
        detail: dict[str, Any],
    ) -> None:
        try:
            from forge_agent.core.audit import record_audit_event

            record_audit_event(
                self,
                event_type=event_type,
                actor=actor,
                resource="/api/usage/summary",
                outcome=outcome,
                detail=detail,
            )
        except Exception:
            pass

    def hide_usage_history(
        self,
        *,
        tenant_daily_cost_usd: float | None = None,
        protect_quota: bool | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        """Soft-hide usage telemetry while preserving append-only quota billing.

        Rows are never deleted: ``hidden_at`` only removes them from dashboard
        summaries and observability windows. ``sum_usage_cost_since`` deliberately
        keeps counting every billing row (hidden or visible), so the daily tenant
        cost quota can never be reset by clearing usage history. When a tenant
        daily cost quota is enabled (or ``protect_quota=True``), hiding is refused.
        """
        quota = self._resolve_tenant_daily_cost_usd(tenant_daily_cost_usd)
        quota_enabled = quota > 0.0
        should_block = bool(protect_quota) if protect_quota is not None else quota_enabled
        if should_block:
            reason = (
                "tenant_daily_cost_quota_enabled"
                if quota_enabled
                else "quota_protection_enabled"
            )
            result = {
                "cleared": 0,
                "hidden_rows": 0,
                "blocked": True,
                "reason": reason,
                "quota_enabled": quota_enabled,
                "tenant_daily_cost_usd": quota,
                "hidden_at": None,
            }
            self._record_usage_audit(
                event_type="quota_exceeded",
                actor=actor,
                outcome="denied",
                detail={
                    "action": "usage_clear_blocked",
                    "reason": reason,
                    "quota_enabled": quota_enabled,
                    "tenant_daily_cost_usd": quota,
                },
            )
            return result
        hidden_at = _utc_now()
        with self._connect(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE usage_ledger
                SET hidden_at = ?
                WHERE hidden_at IS NULL OR hidden_at = ''
                """,
                (hidden_at,),
            )
            hidden_rows = int(cur.rowcount) if cur.rowcount is not None and cur.rowcount >= 0 else 0
        self._record_usage_audit(
            event_type="usage_cleared",
            actor=actor,
            outcome="ok",
            detail={
                "action": "usage_history_hidden",
                "hidden_rows": hidden_rows,
                "hidden_at": hidden_at,
                "quota_enabled": quota_enabled,
                "tenant_daily_cost_usd": quota,
            },
        )
        return {
            "cleared": hidden_rows,
            "hidden_rows": hidden_rows,
            "blocked": False,
            "reason": "",
            "quota_enabled": quota_enabled,
            "tenant_daily_cost_usd": quota,
            "hidden_at": hidden_at,
        }

    def clear_usage(
        self,
        *,
        tenant_daily_cost_usd: float | None = None,
        protect_quota: bool | None = None,
        actor: str = "local",
    ) -> int:
        """Soft-hide global usage history; returns hidden row count (0 if blocked)."""
        result = self.hide_usage_history(
            tenant_daily_cost_usd=tenant_daily_cost_usd,
            protect_quota=protect_quota,
            actor=actor,
        )
        return int(result.get("cleared") or 0)

    def get_session_stats(self, session_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_spans,
                    COALESCE(SUM(CASE WHEN kind = 'tool' THEN 1 ELSE 0 END), 0) AS tool_calls,
                    COALESCE(SUM(CASE WHEN kind = 'compaction' OR name = 'overflow_recovery_compact' THEN 1 ELSE 0 END), 0) AS compactions,
                    COALESCE(SUM(CASE
                        WHEN kind='llm' AND json_valid(metadata_json)
                             AND json_extract(metadata_json, '$.subagent_id') IS NOT NULL THEN 0
                        ELSE latency_ms END), 0) AS total_latency_ms,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(completion_tokens), 0) AS completion_tokens
                FROM traces
                WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()
            usage = self._summarize_calls(conn, session_id)
            cp_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM file_checkpoints WHERE session_id = ? AND rolled_back = 0",
                (session_id,),
            ).fetchone()
        stats = dict(row) if row else {}
        prompt_tokens = int(stats.get("prompt_tokens", 0))
        completion_tokens = int(stats.get("completion_tokens", 0))
        stats["total_tokens"] = prompt_tokens + completion_tokens

        stats.update(usage)
        stats["checkpoints_count"] = int(cp_row["cnt"]) if cp_row else 0
        return stats

    def get_global_usage_summary(self) -> dict[str, Any]:
        """Aggregate lifetime token, KV-Cache savings, and USD cost telemetry across all sessions."""
        with self._connect() as conn:
            sess_row = conn.execute(
                "SELECT COUNT(*) AS total_sessions FROM sessions"
            ).fetchone()
            agg_row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN kind = 'tool' THEN 1 ELSE 0 END), 0) AS tool_calls,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(completion_tokens), 0) AS completion_tokens
                FROM usage_ledger
                WHERE COALESCE(hidden_at, '') = ''
                """
            ).fetchone()
            usage = self._summarize_calls(conn)

        prompt_tokens = int(agg_row["prompt_tokens"]) if agg_row else 0
        completion_tokens = int(agg_row["completion_tokens"]) if agg_row else 0
        return {
            "total_sessions": int(sess_row["total_sessions"]) if sess_row else 0,
            **usage,
            "tool_calls": int(agg_row["tool_calls"]) if agg_row else 0,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }

    # ==================== v0.7: TRANSACTIONAL FILE CHECKPOINTS ====================
    def record_file_checkpoint(
        self,
        *,
        session_id: str,
        run_id: str,
        step: int,
        tool_name: str,
        rel_path: str,
        existed: bool,
        before_content: str | None,
        after_version: str | None = None,
        diff_text: str = "",
    ) -> dict[str, Any]:
        cp_id = f"cp_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO file_checkpoints (
                    id, session_id, run_id, step, tool_name, rel_path,
                    existed, before_content, after_version, diff_text, rolled_back, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    cp_id,
                    session_id,
                    run_id,
                    step,
                    tool_name,
                    rel_path,
                    1 if existed else 0,
                    before_content,
                    after_version,
                    diff_text,
                    now,
                ),
            )
        return self.get_checkpoint(cp_id)  # type: ignore[return-value]

    def get_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM file_checkpoints WHERE id = ?",
                (checkpoint_id,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["existed"] = bool(item["existed"])
        item["rolled_back"] = bool(item["rolled_back"])
        return item

    def list_checkpoints(
        self,
        session_id: str,
        run_id: str | None = None,
        include_content: bool = False,
    ) -> list[dict[str, Any]]:
        if include_content:
            select_cols = "*"
        else:
            select_cols = (
                "id, session_id, run_id, step, tool_name, rel_path, existed, "
                "after_version, substr(diff_text, 1, 4000) AS diff_text, "
                "rolled_back, created_at, rolled_back_at"
            )
        query = f"SELECT {select_cols} FROM file_checkpoints WHERE session_id = ?"
        params: list[Any] = [session_id]
        if run_id is not None:
            query += " AND run_id = ?"
            params.append(run_id)
        query += " ORDER BY rowid DESC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["existed"] = bool(item["existed"])
            item["rolled_back"] = bool(item["rolled_back"])
            if not include_content:
                item.pop("before_content", None)
            out.append(item)
        return out

    def mark_checkpoint_rolled_back(self, checkpoint_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE file_checkpoints SET rolled_back = 1, rolled_back_at = ? WHERE id = ?",
                (now, checkpoint_id),
            )
        return self.get_checkpoint(checkpoint_id)

    # ==================== v0.18: SHADOW GIT WORKSPACE SNAPSHOTS ====================
    def record_workspace_snapshot(
        self,
        *,
        session_id: str,
        run_id: str,
        step: int,
        trigger_tool: str,
        label: str,
        tree_sha: str,
        after_tree: str | None = None,
        diff_preview: str = "",
    ) -> dict[str, Any]:
        snap_id = f"snap_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO workspace_snapshots (
                    id, session_id, run_id, step, trigger_tool, label,
                    tree_sha, after_tree, diff_preview, restored, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    snap_id,
                    session_id,
                    run_id,
                    step,
                    trigger_tool,
                    label[:200],
                    tree_sha,
                    after_tree,
                    diff_preview[:8000],
                    now,
                ),
            )
        return self.get_workspace_snapshot(snap_id)  # type: ignore[return-value]

    def get_workspace_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM workspace_snapshots WHERE id = ?",
                (snapshot_id,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["restored"] = bool(item["restored"])
        return item

    def list_workspace_snapshots(self, session_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM workspace_snapshots WHERE session_id = ? ORDER BY rowid DESC LIMIT ?",
                (session_id, max(1, min(50, limit))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["restored"] = bool(item["restored"])
            out.append(item)
        return out

    def mark_workspace_snapshot_restored(self, snapshot_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE workspace_snapshots SET restored = 1, restored_at = ? WHERE id = ?",
                (now, snapshot_id),
            )
        return self.get_workspace_snapshot(snapshot_id)

    # ==================== v0.54: WORKER HANDOFF BASELINES ====================
    @staticmethod
    def _decode_handoff_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for col, default in (
            ("changed_paths_json", []),
            ("files_json", []),
            ("worker_verification_json", []),
            ("adopted_paths_json", []),
            ("adopted_hunks_json", {}),
            ("undo_state_json", {}),
            ("final_verification_json", []),
        ):
            raw = item.pop(col, "")
            key = col.removesuffix("_json")
            try:
                item[key] = json.loads(raw) if raw else default
            except json.JSONDecodeError:
                item[key] = default
        item["worker_verification_stale"] = bool(item.get("worker_verification_stale"))
        return item

    def record_worker_handoff(
        self,
        *,
        session_id: str,
        run_id: str,
        subagent_id: str,
        main_workspace: str,
        worktree_path: str,
        worktree_branch: str,
        base_commit: str,
        changed_paths: list[str],
        files: list[dict[str, Any]],
        patch_text: str,
        worker_status: str,
        worker_verification: list[dict[str, Any]] | None = None,
        worker_revision: str = "",
        task_id: str = "",
        task_prompt: str = "",
        retry_of: str = "",
    ) -> dict[str, Any]:
        handoff_id = f"hoff_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO worker_handoffs (
                    id, session_id, run_id, subagent_id, task_id, task_prompt,
                    main_workspace, worktree_path, worktree_branch, base_commit,
                    changed_paths_json, files_json, patch_text,
                    worker_status, worker_verification_json, worker_revision,
                    worker_verification_stale, status,
                    adopted_paths_json, adopted_hunks_json,
                    undo_snapshot_id, undo_state_json,
                    acceptance_status, final_verification_json, final_revision,
                    retry_of, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending', '[]', '{}', '', '{}', 'stale', '[]', '', ?, ?, ?)
                """,
                (
                    handoff_id,
                    session_id,
                    run_id,
                    subagent_id,
                    task_id,
                    task_prompt[:2000],
                    main_workspace,
                    worktree_path,
                    worktree_branch,
                    base_commit,
                    json.dumps(changed_paths, ensure_ascii=False),
                    json.dumps(files, ensure_ascii=False),
                    patch_text,
                    worker_status,
                    json.dumps(worker_verification or [], ensure_ascii=False),
                    worker_revision,
                    retry_of,
                    now,
                    now,
                ),
            )
        return self.get_worker_handoff(handoff_id)  # type: ignore[return-value]

    def get_worker_handoff(self, handoff_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM worker_handoffs WHERE id = ?",
                (handoff_id,),
            ).fetchone()
        return self._decode_handoff_row(row) if row else None

    def list_worker_handoffs(self, session_id: str, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM worker_handoffs WHERE session_id = ? ORDER BY rowid DESC LIMIT ?",
                (session_id, max(1, min(100, limit))),
            ).fetchall()
        return [self._decode_handoff_row(r) for r in rows]

    def update_worker_handoff(
        self,
        handoff_id: str,
        *,
        expected_statuses: tuple[str, ...] | set[str] | list[str] | None = None,
        **fields: Any,
    ) -> dict[str, Any] | None:
        json_cols = {
            "changed_paths": "changed_paths_json",
            "files": "files_json",
            "worker_verification": "worker_verification_json",
            "adopted_paths": "adopted_paths_json",
            "adopted_hunks": "adopted_hunks_json",
            "undo_state": "undo_state_json",
            "final_verification": "final_verification_json",
        }
        plain_cols = {
            "status",
            "worker_verification_stale",
            "undo_snapshot_id",
            "acceptance_status",
            "final_revision",
            "retry_of",
        }
        sets: list[str] = []
        params: list[Any] = []
        for k, v in fields.items():
            if k in json_cols:
                sets.append(f"{json_cols[k]} = ?")
                params.append(json.dumps(v, ensure_ascii=False))
            elif k in plain_cols:
                sets.append(f"{k} = ?")
                params.append(int(bool(v)) if k == "worker_verification_stale" else v)
        if not sets:
            return self.get_worker_handoff(handoff_id)
        sets.append("updated_at = ?")
        params.append(_utc_now())
        params.append(handoff_id)
        where = "id = ?"
        if expected_statuses is not None:
            allowed = list(expected_statuses)
            if not allowed:
                raise ValueError("交接记录状态校验集合为空。")
            placeholders = ",".join("?" for _ in allowed)
            where += f" AND status IN ({placeholders})"
            params.extend(allowed)
        with self._connect(immediate=True) as conn:
            cur = conn.execute(f"UPDATE worker_handoffs SET {', '.join(sets)} WHERE {where}", params)
            if expected_statuses is not None and cur.rowcount == 0:
                existing = conn.execute(
                    "SELECT status FROM worker_handoffs WHERE id = ?",
                    (handoff_id,),
                ).fetchone()
                if existing is not None:
                    raise ValueError(f"交接记录状态已变更为 '{existing['status']}'，不能执行当前操作。")
                return None
        return self.get_worker_handoff(handoff_id)

    @staticmethod
    def _decode_review_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["findings"] = json.loads(d.pop("findings_json", "[]") or "[]")
        except json.JSONDecodeError:
            d["findings"] = []
        try:
            d["files_reviewed"] = json.loads(d.pop("files_reviewed_json", "[]") or "[]")
        except json.JSONDecodeError:
            d["files_reviewed"] = []
        d["review_id"] = d["id"]
        return d

    def create_code_review(
        self,
        *,
        review_id: str,
        session_id: str,
        run_id: str = "",
        handoff_id: str = "",
        diff_hash: str = "",
        verdict: str = "comment",
        blocking_count: int = 0,
        summary: str = "",
        findings: list[dict[str, Any]] | None = None,
        files_reviewed: list[str] | None = None,
        model: str = "",
        total_tokens: int = 0,
        cost_usd: float = 0.0,
        latency_ms: int = 0,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO code_reviews (
                    id, session_id, run_id, handoff_id, diff_hash, verdict,
                    blocking_count, summary, findings_json, files_reviewed_json,
                    model, total_tokens, cost_usd, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    session_id,
                    run_id,
                    handoff_id,
                    diff_hash,
                    verdict,
                    int(blocking_count),
                    summary,
                    json.dumps(findings or [], ensure_ascii=False),
                    json.dumps(files_reviewed or [], ensure_ascii=False),
                    model,
                    int(total_tokens),
                    float(cost_usd),
                    int(latency_ms),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM code_reviews WHERE id = ?", (review_id,)).fetchone()
        return self._decode_review_row(row)

    def get_code_review(self, review_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM code_reviews WHERE id = ?", (review_id,)).fetchone()
        return self._decode_review_row(row) if row else None

    def list_code_reviews(
        self,
        session_id: str,
        *,
        handoff_id: str = "",
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if handoff_id:
                rows = conn.execute(
                    "SELECT * FROM code_reviews WHERE session_id = ? AND handoff_id = ? ORDER BY rowid DESC LIMIT ?",
                    (session_id, handoff_id, max(1, min(100, limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM code_reviews WHERE session_id = ? ORDER BY rowid DESC LIMIT ?",
                    (session_id, max(1, min(100, limit))),
                ).fetchall()
        return [self._decode_review_row(r) for r in rows]

    # ------------------------------------------------------------------
    # Episodic cross-session workspace memory (SQLite FTS5 + LIKE fallback)
    # ------------------------------------------------------------------

    @staticmethod
    def _decode_episodic_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for col, key in (("related_paths_json", "related_paths"), ("tags_json", "tags")):
            raw = item.pop(col, "[]") or "[]"
            try:
                parsed = json.loads(raw)
                item[key] = parsed if isinstance(parsed, list) else []
            except (TypeError, json.JSONDecodeError):
                item[key] = []
        return item

    def upsert_episodic_memory(
        self,
        *,
        workspace: str | Path | None = None,
        workspace_key: str = "",
        memory_id: str | None = None,
        source_session_id: str = "",
        title: str,
        category: str = "bugfix",
        problem_pattern: str = "",
        root_cause: str = "",
        solution: str,
        related_paths: list[str] | None = None,
        tags: list[str] | None = None,
        confidence: float = 0.8,
    ) -> dict[str, Any]:
        from forge_agent.core.memory import _SECRET_LIKE_RE
        from forge_agent.core.redaction import redact_text

        ws_key = (workspace_key or "").strip() or (
            _episodic_workspace_key(workspace) if workspace is not None else ""
        )
        if not ws_key:
            raise ValueError("workspace is required for episodic memory.")

        raw_title = (title or "").strip()
        raw_solution = (solution or "").strip()
        if not raw_title or not raw_solution:
            raise ValueError("Memory title and solution must be non-empty.")
        if len(raw_title) > 120:
            raise ValueError("Memory title is too long (max 120 chars).")
        if len(raw_solution) > 800:
            raise ValueError("Memory solution is too long (max 800 chars).")

        cat = (category or "bugfix").strip().lower()
        if cat not in _EPISODIC_CATEGORIES:
            raise ValueError(f"Unsupported memory category '{category}'.")

        raw_paths = [str(p).strip() for p in (related_paths or []) if str(p).strip()][:30]
        raw_tags = [str(t).strip() for t in (tags or []) if str(t).strip()][:20]
        combined_raw = "\n".join(
            [raw_title, problem_pattern or "", root_cause or "", raw_solution, *raw_paths, *raw_tags]
        )
        if _SECRET_LIKE_RE.search(combined_raw):
            raise ValueError("Blocked: refusing to persist API keys or private key material into memory.")

        clean_title = redact_text(" ".join(raw_title.splitlines()).strip())
        clean_solution = redact_text(raw_solution)[:800]
        clean_pattern = redact_text((problem_pattern or "").strip())[:1000]
        clean_cause = redact_text((root_cause or "").strip())[:800]
        clean_paths = [redact_text(p)[:240] for p in raw_paths]
        clean_tags = [redact_text(t)[:40] for t in raw_tags]
        if _SECRET_LIKE_RE.search(f"{clean_title}\n{clean_solution}\n{clean_pattern}"):
            raise ValueError("Blocked: memory still contains secret-like content after redaction.")
        try:
            conf = max(0.0, min(1.0, float(confidence)))
        except (TypeError, ValueError):
            conf = 0.8

        now = _utc_now()
        with self._connect(immediate=True) as conn:
            existing: sqlite3.Row | None = None
            if memory_id:
                cand = conn.execute(
                    "SELECT * FROM episodic_memories WHERE id = ?", (memory_id,)
                ).fetchone()
                if cand is not None:
                    if cand["workspace_key"] != ws_key:
                        raise ValueError("Memory ID belongs to a different workspace.")
                    existing = cand
            if existing is None:
                rows = conn.execute(
                    "SELECT * FROM episodic_memories WHERE workspace_key = ? ORDER BY updated_at DESC",
                    (ws_key,),
                ).fetchall()
                norm_title = clean_title.strip().lower()
                existing = next(
                    (r for r in rows if str(r["title"]).strip().lower() == norm_title),
                    None,
                )

            entry_id = str(existing["id"]) if existing is not None else (memory_id or uuid.uuid4().hex[:12])
            if existing is not None and related_paths is None:
                clean_paths = json.loads(existing["related_paths_json"] or "[]")
            if existing is not None and tags is None:
                clean_tags = json.loads(existing["tags_json"] or "[]")
            src_sid = (source_session_id or "").strip() or (
                str(existing["source_session_id"] or "") if existing is not None else ""
            )
            created_at = str(existing["created_at"]) if existing is not None else now

            conn.execute(
                """
                INSERT INTO episodic_memories (
                    id, workspace_key, source_session_id, title, category,
                    problem_pattern, root_cause, solution, related_paths_json,
                    tags_json, confidence, hit_count, last_used_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, 0), ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    workspace_key=excluded.workspace_key,
                    source_session_id=excluded.source_session_id,
                    title=excluded.title,
                    category=excluded.category,
                    problem_pattern=excluded.problem_pattern,
                    root_cause=excluded.root_cause,
                    solution=excluded.solution,
                    related_paths_json=excluded.related_paths_json,
                    tags_json=excluded.tags_json,
                    confidence=excluded.confidence,
                    updated_at=excluded.updated_at
                """,
                (
                    entry_id,
                    ws_key,
                    src_sid,
                    clean_title,
                    cat,
                    clean_pattern,
                    clean_cause,
                    clean_solution,
                    json.dumps(clean_paths, ensure_ascii=False),
                    json.dumps(clean_tags, ensure_ascii=False),
                    conf,
                    int(existing["hit_count"]) if existing is not None else 0,
                    str(existing["last_used_at"] or "") if existing is not None and existing["last_used_at"] else None,
                    created_at,
                    now,
                ),
            )
            if self._fts5_available:
                try:
                    conn.execute("DELETE FROM episodic_memories_fts WHERE memory_id = ?", (entry_id,))
                    conn.execute(
                        """
                        INSERT INTO episodic_memories_fts (
                            memory_id, workspace_key, title, problem_pattern, root_cause, solution, tags
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            entry_id,
                            ws_key,
                            clean_title,
                            clean_pattern,
                            clean_cause,
                            clean_solution,
                            " ".join(clean_tags),
                        ),
                    )
                except sqlite3.OperationalError as exc:
                    if _is_fts5_missing_error(exc):
                        self._fts5_available = False
                    else:
                        # Roll back the whole write transaction so main table and FTS index never drift apart.
                        raise
            row = conn.execute("SELECT * FROM episodic_memories WHERE id = ?", (entry_id,)).fetchone()
        return self._decode_episodic_row(row)

    def get_episodic_memory(self, memory_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM episodic_memories WHERE id = ?", (memory_id,)
            ).fetchone()
        return self._decode_episodic_row(row) if row else None

    def search_episodic_memories(
        self,
        workspace: str | Path,
        query: str,
        *,
        limit: int = 5,
        category: str = "",
    ) -> list[dict[str, Any]]:
        ws_key = _episodic_workspace_key(workspace)
        cat = (category or "").strip().lower()
        safe_limit = max(1, min(50, int(limit or 5)))
        q_clean = (query or "").strip()
        if not q_clean:
            return []
        tokens = _episodic_query_tokens(q_clean)

        fts_rank: dict[str, float] = {}
        clean_fts_tokens = [str(t).replace('"', "").strip() for t in tokens[:12]]
        clean_fts_tokens = [t for t in clean_fts_tokens if len(t) >= 1 and not t.isspace()]
        if self._fts5_available and clean_fts_tokens:
            match_expr = " OR ".join(f'"{t}"' for t in clean_fts_tokens)
            try:
                with self._connect() as conn:
                    params: list[Any] = [match_expr, ws_key]
                    cat_sql = ""
                    if cat:
                        cat_sql = " AND m.category = ?"
                        params.append(cat)
                    frows = conn.execute(
                        f"""
                        SELECT m.id AS id, bm25(episodic_memories_fts) AS rank
                        FROM episodic_memories_fts
                        JOIN episodic_memories m ON m.id = episodic_memories_fts.memory_id
                        WHERE episodic_memories_fts MATCH ? AND m.workspace_key = ?{cat_sql}
                        ORDER BY rank LIMIT 200
                        """,
                        tuple(params),
                    ).fetchall()
                for fr in frows:
                    # Keep raw bm25() value (negative, lower = more relevant); do not use abs() later.
                    fts_rank[str(fr["id"])] = float(fr["rank"] or 0.0)
            except sqlite3.OperationalError as exc:
                if _is_fts5_missing_error(exc):
                    self._fts5_available = False
                fts_rank = {}

        with self._connect() as conn:
            if cat:
                rows = conn.execute(
                    "SELECT * FROM episodic_memories WHERE workspace_key = ? AND category = ? ORDER BY updated_at DESC LIMIT 5000",
                    (ws_key, cat),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM episodic_memories WHERE workspace_key = ? ORDER BY updated_at DESC LIMIT 5000",
                    (ws_key,),
                ).fetchall()

        q_lower = q_clean.lower()
        ascii_tokens = [t for t in tokens if re.match(r"^[a-z0-9_]", t)]
        cjk_bigrams = _episodic_cjk_bigrams(q_clean)
        cjk_runs = [r for r in _episodic_cjk_runs(q_clean) if len(r) >= 3]
        min_cjk_matches = 2 if len(cjk_bigrams) >= 5 else 1

        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            item = self._decode_episodic_row(row)
            title_l = str(item["title"]).lower()
            pat_l = str(item["problem_pattern"]).lower()
            cause_l = str(item["root_cause"]).lower()
            sol_l = str(item["solution"]).lower()
            tags_l = " ".join(str(t) for t in item["tags"]).lower()
            paths_l = " ".join(str(p) for p in item["related_paths"]).lower()
            ascii_lex = 0.0
            for tok in ascii_tokens:
                if tok in title_l:
                    ascii_lex += 4.0
                if tok in pat_l:
                    ascii_lex += 3.0
                if tok in tags_l:
                    ascii_lex += 3.0
                if tok in cause_l:
                    ascii_lex += 2.0
                if tok in sol_l:
                    ascii_lex += 1.0
                if tok in paths_l:
                    ascii_lex += 1.5
            lex = ascii_lex

            # Chinese n-gram overlap scoring: partial bigrams match shorter titles even when the
            # contiguous unicode61 FTS token is the entire CJK phrase.
            matched_cjk = 0
            for bg in cjk_bigrams:
                best_w = 0.0
                if bg in title_l:
                    best_w = max(best_w, 4.0)
                if bg in pat_l or bg in tags_l:
                    best_w = max(best_w, 3.5)
                if bg in cause_l or bg in sol_l:
                    best_w = max(best_w, 1.5)
                if bg in paths_l:
                    best_w = max(best_w, 1.0)
                if best_w > 0:
                    matched_cjk += 1
                    lex += best_w

            cjk_phrase_hit = False
            for run in cjk_runs:
                if run in title_l or run in pat_l:
                    lex += 12.0
                    cjk_phrase_hit = True
                elif run in sol_l or run in cause_l:
                    lex += 6.0
                    cjk_phrase_hit = True

            full_hit = len(q_lower) >= 2 and (
                q_lower in title_l
                or q_lower in pat_l
                or q_lower in sol_l
                or q_lower in cause_l
                or q_lower in tags_l
            )
            if full_hit:
                lex += 5.0

            item_id = str(item["id"])
            has_non_cjk_hit = ascii_lex > 0.0 or item_id in fts_rank
            if (
                cjk_bigrams
                and not has_non_cjk_hit
                and matched_cjk < min_cjk_matches
                and not (full_hit or cjk_phrase_hit)
            ):
                continue
            if lex <= 0 and item_id not in fts_rank:
                continue
            rank_bonus = min(4.0, _bm25_relevance_bonus(fts_rank.get(item_id)))
            quality = float(item["confidence"]) * 0.5 + min(3.0, math.log1p(int(item["hit_count"])) * 0.3)
            score = lex + rank_bonus + quality
            item["score"] = round(score, 4)
            scored.append((score, item))

        scored.sort(key=lambda pair: (pair[0], pair[1]["updated_at"]), reverse=True)
        return [item for _, item in scored[:safe_limit]]

    def touch_episodic_memories(self, memory_ids: list[str]) -> None:
        clean_ids = list(dict.fromkeys(str(mid) for mid in (memory_ids or []) if str(mid).strip()))
        if not clean_ids:
            return
        now = _utc_now()
        with self._connect(immediate=True) as conn:
            for start in range(0, len(clean_ids), 400):
                batch = clean_ids[start:start + 400]
                marks = ",".join("?" for _ in batch)
                conn.execute(
                    f"UPDATE episodic_memories SET hit_count = hit_count + 1, last_used_at = ? WHERE id IN ({marks})",
                    (now, *batch),
                )

    def list_episodic_memories(
        self, workspace: str | Path, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        ws_key = _episodic_workspace_key(workspace)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM episodic_memories WHERE workspace_key = ? ORDER BY updated_at DESC, rowid DESC LIMIT ?",
                (ws_key, max(1, min(500, int(limit or 50)))),
            ).fetchall()
        return [self._decode_episodic_row(r) for r in rows]

    def delete_episodic_memory(self, memory_id: str) -> bool:
        with self._connect(immediate=True) as conn:
            cur = conn.execute("DELETE FROM episodic_memories WHERE id = ?", (memory_id,))
            if self._fts5_available:
                try:
                    conn.execute("DELETE FROM episodic_memories_fts WHERE memory_id = ?", (memory_id,))
                except sqlite3.OperationalError as exc:
                    if _is_fts5_missing_error(exc):
                        self._fts5_available = False
                    else:
                        raise
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Scheduled autonomous jobs & background job runs (v0.67.0)
    # ------------------------------------------------------------------

    _SCHEDULED_JOB_UPDATE_COLUMNS = frozenset(
        {
            "name",
            "workspace",
            "cron_expr",
            "job_type",
            "payload_json",
            "enabled",
            "max_cost_usd",
            "daily_budget_usd",
            "permission_mode",
            "next_run_at",
            "last_run_at",
            "last_status",
            "updated_at",
        }
    )
    _JOB_RUN_UPDATE_COLUMNS = frozenset(
        {
            "status",
            "finished_at",
            "session_id",
            "exit_code",
            "total_tokens",
            "cost_usd",
            "summary",
            "error",
            "owner_pid",
            "owner_instance",
        }
    )

    @staticmethod
    def _redact_job_text(value: Any) -> str:
        # Lazy import: forge_agent.core.__init__ eagerly imports modules that
        # import this store, so a module-level core import here would be circular.
        from forge_agent.core.redaction import redact_text

        if value is None:
            return ""
        return redact_text(str(value))

    @staticmethod
    def _coerce_job_enabled(value: Any) -> int:
        if isinstance(value, str):
            return 0 if value.strip().lower() in {"", "0", "false", "no", "off"} else 1
        return 1 if value else 0

    @staticmethod
    def _row_to_scheduled_job(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        raw_payload = item.pop("payload_json", "{}")
        try:
            payload = json.loads(raw_payload) if raw_payload else {}
        except (TypeError, ValueError):
            payload = {}
        item["payload"] = payload if isinstance(payload, dict) else {}
        item["enabled"] = bool(item.get("enabled"))
        max_cost = item.get("max_cost_usd")
        item["max_cost_usd"] = float(max_cost) if max_cost is not None else 0.0
        daily_budget = item.get("daily_budget_usd")
        item["daily_budget_usd"] = float(daily_budget) if daily_budget is not None else 0.0
        return item

    @staticmethod
    def _row_to_job_run(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        tokens = item.get("total_tokens")
        item["total_tokens"] = int(tokens) if tokens is not None else 0
        cost = item.get("cost_usd")
        item["cost_usd"] = float(cost) if cost is not None else 0.0
        exit_code = item.get("exit_code")
        item["exit_code"] = int(exit_code) if exit_code is not None else None
        owner_pid = item.get("owner_pid")
        item["owner_pid"] = int(owner_pid) if owner_pid is not None else None
        item["owner_instance"] = str(item.get("owner_instance") or "")
        return item

    def create_scheduled_job(self, job: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(job, dict):
            raise ValueError("job must be a dict")
        job_id = str(job.get("id") or "").strip()
        if not job_id:
            raise ValueError("Scheduled job 'id' is required.")
        now = _utc_now()
        raw_payload = job.get("payload_json")
        if raw_payload is None and "payload" in job:
            raw_payload = job.get("payload")
        if raw_payload is None:
            payload_json = "{}"
        elif isinstance(raw_payload, str):
            payload_json = raw_payload
        else:
            payload_json = json.dumps(raw_payload, ensure_ascii=False)
        raw_enabled = job.get("enabled")
        enabled = self._coerce_job_enabled(True if raw_enabled is None else raw_enabled)
        raw_max_cost = job.get("max_cost_usd")
        max_cost = float(raw_max_cost) if raw_max_cost is not None else 0.25
        raw_daily_budget = job.get("daily_budget_usd")
        daily_budget = float(raw_daily_budget) if raw_daily_budget is not None else 1.0
        permission_mode = _normalize_scheduled_permission_mode(
            job.get("permission_mode"),
            default="auto",
        )
        created_at = str(job.get("created_at") or now)
        updated_at = str(job.get("updated_at") or now)
        with self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO scheduled_jobs (
                    id, name, workspace, cron_expr, job_type, payload_json,
                    enabled, max_cost_usd, daily_budget_usd, permission_mode,
                    next_run_at, last_run_at, last_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    str(job.get("name") or ""),
                    str(job.get("workspace") or ""),
                    str(job.get("cron_expr") or ""),
                    str(job.get("job_type") or ""),
                    payload_json,
                    enabled,
                    max_cost,
                    daily_budget,
                    permission_mode,
                    str(job.get("next_run_at") or now),
                    job.get("last_run_at"),
                    job.get("last_status"),
                    created_at,
                    updated_at,
                ),
            )
        created = self.get_scheduled_job(job_id)
        assert created is not None
        return created

    def get_scheduled_job(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
        return self._row_to_scheduled_job(row) if row else None

    def list_scheduled_jobs(self, *, enabled: bool | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if enabled is None:
                rows = conn.execute(
                    "SELECT * FROM scheduled_jobs ORDER BY created_at ASC, id ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scheduled_jobs WHERE enabled = ? ORDER BY created_at ASC, id ASC",
                    (1 if enabled else 0,),
                ).fetchall()
        return [self._row_to_scheduled_job(r) for r in rows]

    def update_scheduled_job(self, job_id: str, fields: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(fields, dict):
            raise ValueError("fields must be a dict")
        unknown = sorted(set(fields) - self._SCHEDULED_JOB_UPDATE_COLUMNS)
        if unknown:
            raise ValueError(f"Unknown scheduled job field(s): {', '.join(unknown)}")
        updates: dict[str, Any] = {}
        for key, value in fields.items():
            if key == "enabled":
                updates[key] = self._coerce_job_enabled(value)
            elif key in {"max_cost_usd", "daily_budget_usd"}:
                updates[key] = float(value)
            elif key == "payload_json":
                if isinstance(value, str):
                    updates[key] = value
                else:
                    updates[key] = json.dumps(value if value is not None else {}, ensure_ascii=False)
            elif key == "permission_mode":
                updates[key] = _normalize_scheduled_permission_mode(value)
            elif key == "owner_pid":
                updates[key] = int(value) if value is not None else None
            elif key == "owner_instance":
                updates[key] = str(value or "")
            else:
                updates[key] = value
        if not updates.get("updated_at"):
            updates["updated_at"] = _utc_now()
        assignments = ", ".join(f"{col} = ?" for col in updates)
        params = list(updates.values())
        params.append(job_id)
        with self._connect(immediate=True) as conn:
            conn.execute(f"UPDATE scheduled_jobs SET {assignments} WHERE id = ?", params)
            row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
        return self._row_to_scheduled_job(row) if row else None

    def delete_scheduled_job(self, job_id: str) -> bool:
        with self._connect(immediate=True) as conn:
            conn.execute("DELETE FROM job_runs WHERE job_id = ?", (job_id,))
            cur = conn.execute("DELETE FROM scheduled_jobs WHERE id = ?", (job_id,))
            return cur.rowcount > 0

    def create_job_run(self, run: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(run, dict):
            raise ValueError("run must be a dict")
        missing = [
            key
            for key in ("id", "job_id", "status", "started_at")
            if not str(run.get(key) or "").strip()
        ]
        if missing:
            raise ValueError(f"Job run missing required field(s): {', '.join(missing)}")
        run_id = str(run["id"])
        raw_exit_code = run.get("exit_code")
        exit_code = int(raw_exit_code) if raw_exit_code is not None else None
        raw_tokens = run.get("total_tokens")
        total_tokens = int(raw_tokens) if raw_tokens is not None else 0
        raw_cost = run.get("cost_usd")
        cost_usd = float(raw_cost) if raw_cost is not None else 0.0
        raw_owner_pid = run.get("owner_pid")
        owner_pid = int(raw_owner_pid) if raw_owner_pid is not None else None
        owner_instance = str(run.get("owner_instance") or "")
        with self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO job_runs (
                    id, job_id, status, started_at, finished_at, session_id,
                    exit_code, total_tokens, cost_usd, summary, error,
                    owner_pid, owner_instance
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(run["job_id"]),
                    str(run["status"]),
                    str(run["started_at"]),
                    run.get("finished_at"),
                    run.get("session_id"),
                    exit_code,
                    total_tokens,
                    cost_usd,
                    self._redact_job_text(run.get("summary")),
                    self._redact_job_text(run.get("error")),
                    owner_pid,
                    owner_instance,
                ),
            )
        created = self.get_job_run(run_id)
        assert created is not None
        return created

    def update_job_run(self, run_id: str, fields: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(fields, dict):
            raise ValueError("fields must be a dict")
        unknown = sorted(set(fields) - self._JOB_RUN_UPDATE_COLUMNS)
        if unknown:
            raise ValueError(f"Unknown job run field(s): {', '.join(unknown)}")
        updates: dict[str, Any] = {}
        for key, value in fields.items():
            if key in {"summary", "error"}:
                updates[key] = self._redact_job_text(value)
            elif key == "exit_code":
                updates[key] = int(value) if value is not None else None
            elif key == "total_tokens":
                updates[key] = int(value) if value is not None else 0
            elif key == "cost_usd":
                updates[key] = float(value) if value is not None else 0.0
            elif key == "owner_pid":
                updates[key] = int(value) if value is not None else None
            elif key == "owner_instance":
                updates[key] = str(value or "")
            else:
                updates[key] = value
        with self._connect(immediate=True) as conn:
            if updates:
                assignments = ", ".join(f"{col} = ?" for col in updates)
                conn.execute(
                    f"UPDATE job_runs SET {assignments} WHERE id = ?",
                    (*updates.values(), run_id),
                )
            row = conn.execute(
                "SELECT * FROM job_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return self._row_to_job_run(row) if row else None

    def get_job_run(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM job_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return self._row_to_job_run(row) if row else None

    def list_job_runs(self, job_id: str, limit: int = 20) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or limit is None:
            limit_value = 20
        else:
            try:
                limit_value = int(limit)
            except (TypeError, ValueError):
                limit_value = 20
        limit_value = max(1, min(500, limit_value))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM job_runs
                WHERE job_id = ?
                ORDER BY started_at DESC, rowid DESC
                LIMIT ?
                """,
                (job_id, limit_value),
            ).fetchall()
        return [self._row_to_job_run(r) for r in rows]

    def has_running_job_run(self, job_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM job_runs WHERE job_id = ? AND status = 'running' LIMIT 1",
                (job_id,),
            ).fetchone()
        return row is not None

    def claim_job_run(
        self,
        job_id: str,
        *,
        run_id: str,
        started_at: str | None = None,
        owner_pid: int | None = None,
        owner_instance: str = "",
        day_start: str | None = None,
        tenant_daily_cost_usd: float = 0.0,
    ) -> dict[str, Any]:
        """Atomically check overlap + budgets and insert a ``running`` job run.

        Runs inside one ``BEGIN IMMEDIATE`` transaction so concurrent schedulers
        (threads or processes) serialize: only one can claim a running row per
        job. The partial unique index ``idx_job_runs_one_running`` is the final
        database-level guard.
        """
        run_id_clean = str(run_id or "").strip()
        if not run_id_clean:
            raise ValueError("run_id is required.")
        started_iso = _normalize_utc_iso(started_at) if started_at else _utc_now()
        if not started_iso:
            started_iso = _utc_now()
        if day_start is None:
            try:
                parsed_start = datetime.fromisoformat(
                    started_iso[:-1] + "+00:00" if started_iso.endswith(("Z", "z")) else started_iso
                )
                if parsed_start.tzinfo is None:
                    parsed_start = parsed_start.replace(tzinfo=timezone.utc)
                day_start_iso = (
                    parsed_start.astimezone(timezone.utc)
                    .replace(hour=0, minute=0, second=0, microsecond=0)
                    .isoformat()
                )
            except ValueError:
                day_start_iso = f"{started_iso[:10]}T00:00:00+00:00"
        else:
            day_start_iso = _normalize_utc_iso(day_start)
        owner_pid_value = int(owner_pid) if owner_pid is not None else os.getpid()
        owner_instance_clean = str(owner_instance or "").strip() or (
            f"store-{owner_pid_value}-{uuid.uuid4().hex[:8]}"
        )
        try:
            tenant_quota = float(tenant_daily_cost_usd or 0.0)
        except (TypeError, ValueError, OverflowError):
            tenant_quota = 0.0
        if not math.isfinite(tenant_quota) or tenant_quota < 0.0:
            tenant_quota = 0.0
        with self._connect(immediate=True) as conn:
            job_row = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            if job_row is None:
                return {"status": "not_found", "job_id": job_id}
            try:
                _normalize_scheduled_permission_mode(job_row["permission_mode"])
            except ValueError:
                return {
                    "status": "invalid_permission_mode",
                    "job_id": job_id,
                    "permission_mode": job_row["permission_mode"],
                }
            running = conn.execute(
                "SELECT id FROM job_runs WHERE job_id = ? AND status = 'running' LIMIT 1",
                (job_id,),
            ).fetchone()
            if running is not None:
                return {
                    "status": "overlap",
                    "job_id": job_id,
                    "running_run_id": str(running["id"]),
                }
            budget = float(job_row["daily_budget_usd"] or 0.0)
            spent_row = conn.execute(
                """
                SELECT COALESCE(SUM(cost_usd), 0.0) AS total
                FROM job_runs
                WHERE job_id = ? AND started_at >= ?
                """,
                (job_id, day_start_iso),
            ).fetchone()
            spent = float(spent_row["total"] or 0.0) if spent_row is not None else 0.0
            if spent >= budget - 1e-12:
                return {
                    "status": "budget_blocked",
                    "job_id": job_id,
                    "spent": round(spent, 6),
                    "budget": budget,
                }
            if tenant_quota > 0.0:
                usage_row = conn.execute(
                    """
                    SELECT COALESCE(SUM(cost_usd), 0.0) AS total
                    FROM usage_ledger
                    WHERE created_at >= ?
                    """,
                    (day_start_iso,),
                ).fetchone()
                tenant_spent = (
                    float(usage_row["total"] or 0.0) if usage_row is not None else 0.0
                )
                if tenant_spent >= tenant_quota - 1e-12:
                    return {
                        "status": "tenant_quota_blocked",
                        "job_id": job_id,
                        "tenant_spent": round(tenant_spent, 6),
                        "tenant_quota": tenant_quota,
                    }
            try:
                conn.execute(
                    """
                    INSERT INTO job_runs (
                        id, job_id, status, started_at, finished_at, session_id,
                        exit_code, total_tokens, cost_usd, summary, error,
                        owner_pid, owner_instance
                    ) VALUES (?, ?, 'running', ?, NULL, NULL, NULL, 0, 0.0, '', '', ?, ?)
                    """,
                    (run_id_clean, job_id, started_iso, owner_pid_value, owner_instance_clean),
                )
            except sqlite3.IntegrityError as exc:
                if "unique" in str(exc).lower():
                    return {"status": "overlap", "job_id": job_id}
                raise
            conn.execute(
                "UPDATE scheduled_jobs SET last_run_at = ? WHERE id = ?",
                (started_iso, job_id),
            )
            run_row = conn.execute(
                "SELECT * FROM job_runs WHERE id = ?",
                (run_id_clean,),
            ).fetchone()
            fresh_job = conn.execute(
                "SELECT * FROM scheduled_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            return {
                "status": "claimed",
                "job_id": job_id,
                "run": self._row_to_job_run(run_row) if run_row is not None else None,
                "job": self._row_to_scheduled_job(fresh_job) if fresh_job is not None else None,
            }

    def get_latest_job_run(self, job_id: str) -> dict[str, Any] | None:
        """Return the most recent job run (including cost/tokens/summary/error)."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM job_runs
                WHERE job_id = ?
                ORDER BY started_at DESC, rowid DESC
                LIMIT 1
                """,
                (job_id,),
            ).fetchone()
        return self._row_to_job_run(row) if row is not None else None

    def get_latest_job_runs(
        self,
        job_ids: Iterable[str] | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Bulk ``last_run`` lookup for GET /api/schedules without N+1 queries."""
        if job_ids is None:
            with self._connect() as conn:
                ids = [
                    str(r["id"])
                    for r in conn.execute("SELECT id FROM scheduled_jobs").fetchall()
                ]
        else:
            ids = [str(item) for item in job_ids if str(item or "").strip()]
        out: dict[str, dict[str, Any]] = {}
        if not ids:
            return out
        with self._connect() as conn:
            for jid in dict.fromkeys(ids):
                row = conn.execute(
                    """
                    SELECT * FROM job_runs
                    WHERE job_id = ?
                    ORDER BY started_at DESC, rowid DESC
                    LIMIT 1
                    """,
                    (jid,),
                ).fetchone()
                if row is not None:
                    out[jid] = self._row_to_job_run(row)
        return out

    def sum_job_cost_since(self, job_id: str, since_iso: str) -> float:
        since_utc = _normalize_utc_iso(since_iso)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(cost_usd), 0.0) AS total
                FROM job_runs
                WHERE job_id = ? AND started_at >= ?
                """,
                (job_id, since_utc),
            ).fetchone()
        if row is None or row["total"] is None:
            return 0.0
        return float(row["total"])

    def mark_orphaned_job_runs_failed(
        self,
        *,
        error: str = "interrupted_on_restart",
        finished_at: str | None = None,
        owner_pid: int | None = None,
        owner_instance: str | None = None,
        live_instances: Iterable[str] | None = None,
    ) -> int:
        now = _utc_now()
        clean_error = self._redact_job_text(error)
        caller_pid = int(owner_pid) if owner_pid is not None else os.getpid()
        caller_instance = str(owner_instance or "")
        live_set = (
            {str(item) for item in live_instances}
            if live_instances is not None
            else None
        )
        with self._connect(immediate=True) as conn:
            rows = conn.execute(
                """
                SELECT id, job_id, owner_pid, owner_instance
                FROM job_runs WHERE status = 'running'
                """
            ).fetchall()
            if not rows:
                return 0
            recover_ids: list[str] = []
            recover_job_ids: set[str] = set()
            for row in rows:
                raw_owner_pid = row["owner_pid"]
                row_instance = str(row["owner_instance"] or "")
                should_recover = False
                if raw_owner_pid is None and not row_instance:
                    # Legacy v0.67 rows without owner metadata are treated as orphans.
                    should_recover = True
                elif owner_instance is not None and row_instance == caller_instance:
                    should_recover = True
                elif raw_owner_pid is None:
                    should_recover = not (
                        live_set is not None and row_instance in live_set
                    )
                else:
                    try:
                        row_pid = int(raw_owner_pid)
                    except (TypeError, ValueError, OverflowError):
                        should_recover = True
                    else:
                        if row_pid == caller_pid:
                            if live_set is not None:
                                should_recover = row_instance not in live_set
                            else:
                                # Conservative: another scheduler instance in this same
                                # live process may still own the run (e.g. CLI run-now).
                                should_recover = False
                        else:
                            should_recover = not _pid_is_alive(row_pid)
                if should_recover:
                    recover_ids.append(str(row["id"]))
                    recover_job_ids.add(str(row["job_id"]))
            if not recover_ids:
                return 0
            job_ids = sorted(recover_job_ids)
            placeholders = ", ".join("?" for _ in recover_ids)
            cur = conn.execute(
                f"""
                UPDATE job_runs
                SET status = 'failed', error = ?, finished_at = COALESCE(?, ?)
                WHERE status = 'running' AND id IN ({placeholders})
                """,
                (clean_error, finished_at, now, *recover_ids),
            )
            job_placeholders = ", ".join("?" for _ in job_ids)
            conn.execute(
                f"UPDATE scheduled_jobs SET last_status = 'failed', updated_at = ? WHERE id IN ({job_placeholders})",
                (now, *job_ids),
            )
            updated = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else len(recover_ids)
        return int(updated)

    # ------------------------------------------------------------------
    # Tamper-evident hash-chained audit log (v0.68.0)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_audit_entry(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        raw_detail = item.get("detail_json", "{}")
        try:
            parsed = json.loads(raw_detail) if raw_detail else {}
        except (TypeError, ValueError):
            parsed = {}
        item["seq"] = int(item.get("seq") or 0)
        item["detail"] = parsed if isinstance(parsed, dict) else {}
        return item

    def append_audit_entry(
        self,
        build_row: Callable[[str], dict[str, Any]],
        *,
        genesis_hash: str = "0" * 64,
    ) -> dict[str, Any]:
        """Append one hash-chained audit row under a single BEGIN IMMEDIATE transaction.

        The caller's ``build_row(prev_hash)`` runs while the write lock is held and
        must return the fully hashed row. Values are stored verbatim (no redaction
        or rewriting here) so the persisted hash chain stays verifiable.
        """
        if not callable(build_row):
            raise ValueError("build_row must be callable")
        with self._connect(immediate=True) as conn:
            latest = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(latest["entry_hash"]) if latest is not None else str(genesis_hash)
            built = build_row(prev_hash)
            if not isinstance(built, dict):
                raise ValueError("build_row must return a dict")
            missing = [
                key
                for key in ("id", "ts", "event_type", "prev_hash", "entry_hash")
                if key not in built or built[key] is None or not str(built[key]).strip()
            ]
            if missing:
                raise ValueError(f"Audit row missing required field(s): {', '.join(missing)}")
            if str(built["prev_hash"]) != prev_hash:
                raise ValueError("Audit row prev_hash does not match the latest chain head")
            raw_actor = built.get("actor")
            actor = "local" if raw_actor is None or not str(raw_actor).strip() else str(raw_actor)
            raw_session = built.get("session_id")
            session_id = "" if raw_session is None else str(raw_session)
            raw_resource = built.get("resource")
            resource = "" if raw_resource is None else str(raw_resource)
            raw_outcome = built.get("outcome")
            outcome = "ok" if raw_outcome is None or not str(raw_outcome).strip() else str(raw_outcome)
            raw_detail = built.get("detail_json")
            if raw_detail is None:
                detail_json = "{}"
            elif isinstance(raw_detail, str):
                detail_json = raw_detail
            else:
                detail_json = json.dumps(raw_detail, ensure_ascii=False)
            cur = conn.execute(
                """
                INSERT INTO audit_log (
                    id, ts, actor, session_id, event_type, resource,
                    outcome, detail_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(built["id"]),
                    str(built["ts"]),
                    actor,
                    session_id,
                    str(built["event_type"]),
                    resource,
                    outcome,
                    detail_json,
                    prev_hash,
                    str(built["entry_hash"]),
                ),
            )
            row = conn.execute(
                "SELECT * FROM audit_log WHERE seq = ?",
                (cur.lastrowid,),
            ).fetchone()
        assert row is not None
        return self._row_to_audit_entry(row)

    @staticmethod
    def _audit_filter_clause(
        *,
        since: str | None = None,
        until: str | None = None,
        event_type: str | None = None,
        session_id: str | None = None,
        actor: str | None = None,
        outcome: str | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if since is not None and since != "":
            clauses.append("ts >= ?")
            params.append(_normalize_utc_iso(since))
        if until is not None and until != "":
            clauses.append("ts <= ?")
            params.append(_normalize_utc_iso(until))
        for column, value in (
            ("event_type", event_type),
            ("session_id", session_id),
            ("actor", actor),
            ("outcome", outcome),
        ):
            if value is not None and value != "":
                clauses.append(f"{column} = ?")
                params.append(value)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    def list_audit_entries(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        event_type: str | None = None,
        session_id: str | None = None,
        actor: str | None = None,
        outcome: str | None = None,
        limit: int = 100,
        offset: int = 0,
        ascending: bool = False,
    ) -> list[dict[str, Any]]:
        where, params = self._audit_filter_clause(
            since=since,
            until=until,
            event_type=event_type,
            session_id=session_id,
            actor=actor,
            outcome=outcome,
        )
        if isinstance(limit, bool) or limit is None:
            limit_value = 100
        else:
            try:
                limit_value = int(limit)
            except (TypeError, ValueError):
                limit_value = 100
        limit_value = max(1, min(100000, limit_value))
        if isinstance(offset, bool) or offset is None:
            offset_value = 0
        else:
            try:
                offset_value = int(offset)
            except (TypeError, ValueError):
                offset_value = 0
        offset_value = max(0, offset_value)
        order = "ASC" if ascending else "DESC"
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_log{where} ORDER BY seq {order} LIMIT ? OFFSET ?",
                (*params, limit_value, offset_value),
            ).fetchall()
        return [self._row_to_audit_entry(r) for r in rows]

    def count_audit_entries(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        event_type: str | None = None,
        session_id: str | None = None,
        actor: str | None = None,
        outcome: str | None = None,
    ) -> int:
        where, params = self._audit_filter_clause(
            since=since,
            until=until,
            event_type=event_type,
            session_id=session_id,
            actor=actor,
            outcome=outcome,
        )
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM audit_log{where}",
                params,
            ).fetchone()
        if row is None or row["cnt"] is None:
            return 0
        return int(row["cnt"])

    def get_audit_entry(self, seq: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_log WHERE seq = ?",
                (seq,),
            ).fetchone()
        return self._row_to_audit_entry(row) if row else None

    def get_latest_audit_entry(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return self._row_to_audit_entry(row) if row else None

    def sum_usage_cost_since(self, since_iso: str) -> float:
        since_utc = _normalize_utc_iso(since_iso)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(cost_usd), 0.0) AS total
                FROM usage_ledger
                WHERE created_at >= ?
                """,
                (since_utc,),
            ).fetchone()
        if row is None or row["total"] is None:
            return 0.0
        return float(row["total"])

    def record_external_usage(
        self,
        *,
        model: str = "unknown",
        kind: str = "llm",
        calls: int = 1,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cached_tokens: int = 0,
        cost_usd: float = 0.0,
        price_revision: str = "external",
        created_at: str | None = None,
        cache_reported: bool | None = None,
        cache_warm: bool = False,
    ) -> dict[str, Any]:
        """Persist non-session LLM usage (eval runs, scheduled CI reviews) in ``usage_ledger``.

        These rows have no owning session/trace. They use a negative synthetic
        ``trace_id`` allocated inside the write transaction, so they can never
        collide with positive ``traces.id`` values billed by ``_bill_trace``.
        ``hidden_at`` stays NULL so the spend is counted by
        ``sum_usage_cost_since`` (tenant quota) and global usage summaries, and
        is soft-hidden together with session usage by ``hide_usage_history``.
        """

        def _nonneg_int(value: Any, default: int = 0) -> int:
            try:
                parsed = int(value)
            except (TypeError, ValueError, OverflowError):
                return default
            return max(0, parsed)

        kind_clean = str(kind or "llm").strip().lower()[:64] or "llm"
        model_clean = str(model or "unknown").strip()[:200] or "unknown"
        calls_clean = _nonneg_int(calls, 1)
        prompt_clean = _nonneg_int(prompt_tokens, 0)
        completion_clean = _nonneg_int(completion_tokens, 0)
        cached_clean = min(_nonneg_int(cached_tokens, 0), prompt_clean)
        try:
            cost_value = float(cost_usd or 0.0)
        except (TypeError, ValueError, OverflowError):
            cost_value = 0.0
        if not math.isfinite(cost_value) or cost_value < 0.0:
            cost_value = 0.0
        cost_clean = round(cost_value, 6)
        price_clean = str(price_revision or "external").strip()[:64] or "external"
        created_clean = _normalize_utc_iso(created_at) if created_at else _utc_now()
        if not created_clean:
            created_clean = _utc_now()
        if cache_reported is None:
            reported_flag = 1 if cached_clean > 0 else 0
        else:
            reported_flag = 1 if cache_reported else 0
        warm_flag = 1 if cache_warm else 0

        with self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT COALESCE(MIN(trace_id), 0) AS min_id FROM usage_ledger WHERE trace_id < 0"
            ).fetchone()
            min_id = int(row["min_id"] or 0) if row is not None else 0
            synthetic_id = min(min_id, 0) - 1
            conn.execute(
                """
                INSERT INTO usage_ledger (
                    trace_id, kind, model, calls, prompt_tokens, completion_tokens,
                    cached_tokens, cost_usd, price_revision, created_at,
                    cache_reported, cache_warm, hidden_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    synthetic_id,
                    kind_clean,
                    model_clean,
                    calls_clean,
                    prompt_clean,
                    completion_clean,
                    cached_clean,
                    cost_clean,
                    price_clean,
                    created_clean,
                    reported_flag,
                    warm_flag,
                ),
            )
        return {
            "trace_id": synthetic_id,
            "kind": kind_clean,
            "model": model_clean,
            "calls": calls_clean,
            "prompt_tokens": prompt_clean,
            "completion_tokens": completion_clean,
            "cached_tokens": cached_clean,
            "cost_usd": cost_clean,
            "price_revision": price_clean,
            "created_at": created_clean,
            "cache_reported": reported_flag,
            "cache_warm": warm_flag,
            "hidden_at": None,
        }

    def record_external_llm_usage(self, **kwargs: Any) -> dict[str, Any]:
        """Alias for :meth:`record_external_usage` (all arguments keyword-only)."""
        return self.record_external_usage(**kwargs)
