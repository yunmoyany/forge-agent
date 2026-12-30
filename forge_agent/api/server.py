"""FastAPI server providing REST APIs, SSE real-time event streaming, HITL approvals, Skills/MCP, and Web Console."""

from __future__ import annotations

import asyncio
import difflib
import hmac
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import time
import uuid
import warnings
import zipfile
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Literal
from urllib.parse import urlparse

import yaml
from fastapi import Body, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from forge_agent import __version__
from forge_agent.api.schemas import (
    ApprovalDecisionRequest,
    CompactSessionRequest,
    ConnectMCPServerRequest,
    CreatePostHookRequest,
    CreateProviderRequest,
    CreateSessionRequest,
    CreateWorktreeRequest,
    FetchProviderModelsRequest,
    ForkSessionRequest,
    GetMCPPromptRequest,
    ImportMCPJsonRequest,
    PermissionRuleRequest,
    PluginInstallRequest,
    PluginToggleRequest,
    PluginVerifyRequest,
    ProbeModelLimitsRequest,
    ReadMCPResourceRequest,
    RevertHunkRequest,
    RewindSessionRequest,
    RunRecipeRequest,
    SnapshotRestoreRequest,
    SaveModeRequest,
    SaveRuleRequest,
    SaveSkillRequest,
    SaveSlashCommandRequest,
    SaveWorkspaceMemoryRequest,
    ScheduleCreateRequest,
    ScheduleUpdateRequest,
    UpsertEpisodicMemoryRequest,
    StartEvalRequest,
    QueuedPrompt,
    StartRunRequest,
    TestLLMConfigRequest,
    TestProviderRequest,
    TogglePostHookRequest,
    ToggleSkillRequest,
    UpdateGlobalSettingsRequest,
    UpdateLLMConfigRequest,
    UpdateMCPServerPolicyRequest,
    UpdateProviderModelLimitsRequest,
    UpdateProviderRequest,
    UpdateSessionRequest,
    WorkerHandoffAdoptRequest,
    WorkerHandoffBatchAdoptRequest,
    CodeReviewRequest,
    ReviewSelfHealRequest,
    WorkspaceGitCommitRequest,
    WorkspaceGitDiscardRequest,
)
from forge_agent.config import Settings, get_settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.checkpoints import rollback_batch, rollback_checkpoint, rollback_run_checkpoints
from forge_agent.core.commands import SlashCommandRegistry
from forge_agent.core.context import SYSTEM_PROMPT, ContextManager
from forge_agent.core.diagnostics import detect_available_providers, run_diagnostics
from forge_agent.core.code_index import WorkspaceCodeIndex
from forge_agent.lsp.manager import get_lsp_manager
from forge_agent.core.diff_hunks import parse_diff_hunks, revert_single_hunk
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import SecurityPolicyHook, matches_denied_secret_path
from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.llm import describe_compact_threshold, resolve_session_compact_threshold
from forge_agent.core.model_limits import (
    ModelLimits,
    ensure_model_limits,
    get_model_limits_registry,
    resolve_model_limits,
)
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.permissions import PermissionRuleStore, derive_permission_rule
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.core.providers import (
    PROVIDER_CATEGORIES,
    PROVIDER_PRESETS,
    QUICK_PROVIDER_IDS,
    fetch_remote_models,
    probe_provider_connection,
    same_origin,
    validate_provider_url,
)
from forge_agent.core.ratelimit import TenantRateLimiter
from forge_agent.core.recipes import RecipeRegistry, run_recipe
from forge_agent.core.recovery import inspect_session_recovery
from forge_agent.core.redaction import redact_text, redact_value
from forge_agent.core.delivery_pipeline import ReviewSelfHealPipeline
from forge_agent.core.reviewer import ReviewerSubagent
from forge_agent.core.rule_provenance import (
    diff_rule_snapshots,
    resolve_effective_rules,
)
from forge_agent.core.verification import workspace_revision
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.replay_html import render_session_replay_html
from forge_agent.core.rules import ScopedRuleRegistry
from forge_agent.core.runtime_config import RuntimeLLMConfig, close_llm_clients
from forge_agent.core.shadow_git import apply_restore, preview_restore
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.core.worker_handoff import (
    BatchHandoffConflictError,
    adopt_worker_handoff,
    batch_adopt_worker_handoffs,
    enrich_handoff_current_acceptance,
    preview_worker_handoff,
    reject_worker_handoff,
    reverify_worker_handoff,
    undo_worker_handoff,
)
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import BENCHMARK_TASKS
from forge_agent.mcp.client import MCPServerConfig
from forge_agent.mcp.manager import MCPManager
from forge_agent.paths import get_bundle_root, get_web_dir, is_desktop_mode, is_frozen
from forge_agent.sandbox import DockerSandboxPool, create_sandbox, resolve_safe_path
from forge_agent.core import git_review
from forge_agent.sandbox.worktree import create_worktree, list_worktrees, remove_worktree, resolve_git_root
from forge_agent.skills.loader import (
    SkillRegistry,
    default_skill_dirs,
    load_disabled_skills,
    save_disabled_skills,
)
from forge_agent.storage.store import SessionStore
from forge_agent.tools.process_manager import get_process_manager


_SSE_MAX_HISTORY = 4096
_SSE_SUBSCRIBER_MAXSIZE = 2048
_PREVIEW_MAX_BYTES = 256 * 1024
_MAX_MCP_PROMPT_CHARS = 32_768


def _bound_mcp_prompt(text: str) -> str:
    """Bound expanded remote MCP prompts so they cannot blow out user message context."""
    if len(text) > _MAX_MCP_PROMPT_CHARS:
        return text[:_MAX_MCP_PROMPT_CHARS] + "\n... [MCP prompt truncated at 32,768 chars]"
    return text


def _enqueue_sse_nonblocking(q: asyncio.Queue[Any], item: Any) -> None:
    """Push to bounded subscriber queue without stalling the producer if a client is slow."""
    if q.full():
        try:
            q.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        q.put_nowait(item)
    except asyncio.QueueFull:
        pass


class _EvalChannel:
    """Replay-buffered SSE channel for live Mini-SWE-Bench progress streaming with Last-Event-ID & keepalives."""

    def __init__(self, eval_id: str) -> None:
        self.eval_id = eval_id
        self.events: deque[tuple[int, str, dict[str, Any]]] = deque(maxlen=_SSE_MAX_HISTORY)
        self.done: bool = False
        self._next_id: int = 1
        self._subscribers: list[asyncio.Queue[tuple[int, str, dict[str, Any]] | None]] = []

    def close(self) -> None:
        self.done = True
        for q in list(self._subscribers):
            _enqueue_sse_nonblocking(q, None)

    async def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        ev_id = self._next_id
        self._next_id += 1
        item = (ev_id, event_name, payload)
        self.events.append(item)
        is_terminal = event_name in {"eval_completed", "eval_failed", "eval_cancelled"}
        if is_terminal:
            self.done = True
        for q in list(self._subscribers):
            _enqueue_sse_nonblocking(q, item)
            if is_terminal:
                _enqueue_sse_nonblocking(q, None)

    async def subscribe(
        self,
        *,
        after_id: int = 0,
        heartbeat_sec: float = 15.0,
    ) -> AsyncIterator[tuple[int, str, dict[str, Any]] | None]:
        q: asyncio.Queue[tuple[int, str, dict[str, Any]] | None] = asyncio.Queue(maxsize=_SSE_SUBSCRIBER_MAXSIZE)
        last_sent = max(0, int(after_id))
        was_done = self.done
        # Register BEFORE replaying history so no concurrent publish/terminal event is ever missed.
        if not was_done:
            self._subscribers.append(q)
        try:
            for ev_id, ev_name, payload in list(self.events):
                if ev_id > last_sent:
                    last_sent = ev_id
                    yield (ev_id, ev_name, payload)
            if was_done:
                return
            if self.done:
                # Terminal event arrived while replaying the initial snapshot — flush remaining events & queue.
                for ev_id, ev_name, payload in list(self.events):
                    if ev_id > last_sent:
                        last_sent = ev_id
                        yield (ev_id, ev_name, payload)
                while True:
                    try:
                        item = q.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if item is None:
                        break
                    ev_id, ev_name, payload = item
                    if ev_id > last_sent:
                        last_sent = ev_id
                        yield (ev_id, ev_name, payload)
                return
            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=max(0.05, heartbeat_sec))
                except asyncio.TimeoutError:
                    if self.done:
                        for ev_id, ev_name, payload in list(self.events):
                            if ev_id > last_sent:
                                last_sent = ev_id
                                yield (ev_id, ev_name, payload)
                        while True:
                            try:
                                pending = q.get_nowait()
                            except asyncio.QueueEmpty:
                                break
                            if pending is None:
                                break
                            ev_id, ev_name, payload = pending
                            if ev_id > last_sent:
                                last_sent = ev_id
                                yield (ev_id, ev_name, payload)
                        break
                    yield None
                    continue
                if item is None:
                    break
                ev_id, ev_name, payload = item
                if ev_id > last_sent:
                    last_sent = ev_id
                    yield (ev_id, ev_name, payload)
        finally:
            if q in self._subscribers:
                self._subscribers.remove(q)


async def _run_git_cmd(cwd: Path, *args: str, timeout: float = 8.0) -> tuple[int, str, str]:
    """Run git safely with non-ASCII path preservation, timeout kill, and Windows transport cleanup."""
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "--no-pager",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.fsmonitor=false",
            *args,
            cwd=str(cwd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (
            proc.returncode if proc.returncode is not None else -1,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
        )
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except Exception:
                pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        return -1, "", "git command timed out"
    finally:
        if proc is not None:
            tr = getattr(proc, "_transport", None)
            if tr is not None:
                try:
                    tr.close()
                except Exception:
                    pass


def _is_denied_secret_path(
    raw_path: str,
    resolved_target: Path | None = None,
    *,
    extra_deny_dirs: tuple[Path, ...] = (),
) -> bool:
    """Check raw + canonical resolved paths against SecurityPolicyHook.DENY_PATH_PATTERNS & Desktop data_dir."""
    return matches_denied_secret_path(
        raw_path,
        resolved_path=resolved_target,
        extra_deny_dirs=extra_deny_dirs,
    )


_SKILL_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


class _RunChannel:
    """Buffers events for a single run with monotonic IDs, Last-Event-ID resume, and keep-alive heartbeats."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.events: deque[tuple[int, AgentEvent]] = deque(maxlen=_SSE_MAX_HISTORY)
        self.done: bool = False
        self._next_id: int = 1
        self._subscribers: list[asyncio.Queue[tuple[int, AgentEvent] | None]] = []

    def close(self) -> None:
        self.done = True
        for q in list(self._subscribers):
            _enqueue_sse_nonblocking(q, None)

    async def publish(self, event: AgentEvent) -> None:
        ev_id = self._next_id
        self._next_id += 1
        item = (ev_id, event)
        self.events.append(item)
        is_terminal = event.type in {
            EventType.RUN_COMPLETED,
            EventType.RUN_FAILED,
            EventType.RUN_CANCELLED,
        }
        if is_terminal:
            self.done = True
        for q in list(self._subscribers):
            _enqueue_sse_nonblocking(q, item)
            if is_terminal:
                _enqueue_sse_nonblocking(q, None)

    async def subscribe(
        self,
        *,
        after_id: int = 0,
        heartbeat_sec: float = 15.0,
    ) -> AsyncIterator[tuple[int, AgentEvent] | None]:
        """Yield `(event_id, event)` pairs with `event_id > after_id`, or `None` for periodic SSE keepalive pings."""
        q: asyncio.Queue[tuple[int, AgentEvent] | None] = asyncio.Queue(maxsize=_SSE_SUBSCRIBER_MAXSIZE)
        last_sent = max(0, int(after_id))
        was_done = self.done
        # Register subscriber BEFORE snapshotting history so zero events are lost in between
        if not was_done:
            self._subscribers.append(q)
        try:
            for ev_id, past in list(self.events):
                if ev_id > last_sent:
                    last_sent = ev_id
                    yield (ev_id, past)
            if was_done:
                return
            if self.done:
                # Terminal event arrived while replaying the initial snapshot — flush all events published since!
                for ev_id, past in list(self.events):
                    if ev_id > last_sent:
                        last_sent = ev_id
                        yield (ev_id, past)
                while True:
                    try:
                        item = q.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if item is None:
                        break
                    ev_id, ev = item
                    if ev_id > last_sent:
                        last_sent = ev_id
                        yield (ev_id, ev)
                return
            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=max(0.05, heartbeat_sec))
                except asyncio.TimeoutError:
                    if self.done:
                        # Drain any remaining buffered events (including terminal event) before closing
                        for ev_id, ev in list(self.events):
                            if ev_id > last_sent:
                                last_sent = ev_id
                                yield (ev_id, ev)
                        while True:
                            try:
                                pending = q.get_nowait()
                            except asyncio.QueueEmpty:
                                break
                            if pending is None:
                                break
                            ev_id, ev = pending
                            if ev_id > last_sent:
                                last_sent = ev_id
                                yield (ev_id, ev)
                        break
                    yield None  # Signal SSE keep-alive comment frame (`: keepalive\n\n`)
                    continue
                if item is None:
                    break
                ev_id, ev = item
                if ev_id > last_sent:
                    last_sent = ev_id
                    yield (ev_id, ev)
        finally:
            if q in self._subscribers:
                self._subscribers.remove(q)


def _prune_completed_channels(channel_map: dict[str, Any], max_entries: int = 128) -> None:
    """Evict oldest completed channels to keep server memory bounded over long uptimes."""
    if len(channel_map) <= max_entries:
        return
    overflow = len(channel_map) - max_entries
    removable = [k for k, ch in channel_map.items() if getattr(ch, "done", False)]
    for k in removable[:overflow]:
        channel_map.pop(k, None)


def _latest_main_llm_prompt_tokens(traces: list[dict[str, Any]]) -> int:
    """Return latest post-compaction main-agent LLM prompt_tokens (ignoring subagent & compaction calls)."""
    for tr in reversed(traces):
        kind = tr.get("kind")
        name = tr.get("name")
        if kind == "compaction" or name == "overflow_recovery_compact":
            break
        if kind != "llm":
            continue
        meta = tr.get("metadata")
        if isinstance(meta, dict):
            if meta.get("subagent_id") or meta.get("purpose") == "compaction":
                continue
        prompt_tokens = int(tr.get("prompt_tokens") or 0)
        if prompt_tokens > 0:
            return prompt_tokens
    return 0


def _hydrate_cm_prefix_readonly(
    cm: ContextManager,
    store: SessionStore,
    session_id: str,
    ws_dir: Path,
) -> None:
    """Hydrate ContextManager's pinned prefix & watermark state from SQLite without writing to the DB."""
    old, _ = store.prefix_state(session_id)
    if not isinstance(old, dict) or not old:
        return
    resolved_key = str(ws_dir.resolve())
    cache_key = resolved_key if ws_dir.exists() else str(ws_dir)
    old_scope = old.get("scope") if isinstance(old.get("scope"), list) else []
    if old_scope and old_scope[0] != resolved_key:
        return
    if len(old_scope) >= 3 and isinstance(old_scope[2], bool):
        cm.use_personal_context = old_scope[2]
    updates = old.get("updates")
    if isinstance(updates, dict):
        cm._index_updates = {str(k): v for k, v in updates.items() if isinstance(v, str)}
    attachments = old.get("turn_attachments")
    if isinstance(attachments, dict):
        cm._turn_attachments = {str(k): v for k, v in attachments.items() if isinstance(v, str)}
    pruned_wm = old.get("pruned_through_seq")
    if isinstance(pruned_wm, int) and not isinstance(pruned_wm, bool):
        cm._pruned_through_seq = pruned_wm
    if isinstance(old.get("initial_mode_block"), str):
        cm._pinned_mode_block = old["initial_mode_block"]
    if isinstance(old.get("complex_repo"), bool):
        cm.complex_repo = old["complex_repo"]
        if old["complex_repo"] is False:
            cm.skills_catalog = ""
    base = old.get("base")
    if isinstance(base, dict):
        files = base.get("files")
        if isinstance(files, list):
            str_files = [str(f) for f in files]
            cm._frozen_file_previews[cache_key] = (
                "[" + ", ".join(str_files) + (", ..." if len(str_files) >= 40 else "") + "]"
            )
        repo_map = base.get("map")
        if isinstance(repo_map, str):
            cm._frozen_repo_maps[cache_key] = repo_map


def _reconcile_breakdown_with_llm(
    bd: dict[str, Any],
    latest_main_llm: int,
) -> dict[str, Any]:
    """Reconcile char-estimated context breakdown against actual latest post-compaction main-agent LLM prompt_tokens."""
    if latest_main_llm <= 0:
        return bd
    est_total = int(bd.get("total_tokens_est") or 0)
    if latest_main_llm <= est_total:
        return bd
    delta = latest_main_llm - est_total
    segments = list(bd.get("segments") or [])
    segments.append(
        {
            "id": "overhead",
            "label": "工具 Schema & Tokenizer 开销",
            "tokens": delta,
            "color": "#94a3b8",
        }
    )
    limit = max(1, int(bd.get("compact_threshold_tokens") or 1))
    return {
        **bd,
        "total_tokens_est": latest_main_llm,
        "pressure_pct": min(100, round((latest_main_llm / limit) * 100)),
        "free_tokens_est": max(0, limit - latest_main_llm),
        "segments": segments,
    }


_SPEND_PATH_RE = re.compile(
    r"^/api/(?:"
    r"sessions/[^/]+/(?:runs|review|review-and-fix|extract-memories|compact|"
    r"handoffs/[^/]+/review)"
    r"|recipes/run|eval/runs|schedules/[^/]+/run-now"
    r"|providers/[^/]+/test|providers/probe-model-limits|config/llm/test"
    r")$"
)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    raw_api_token = cfg.forge_api_token or ""
    api_token = raw_api_token.strip()
    if raw_api_token and not api_token:
        warnings.warn(
            "FORGE_API_TOKEN is whitespace-only; ignoring it and keeping API token authentication disabled.",
            UserWarning,
            stacklevel=2,
        )
    store = SessionStore(cfg.resolved_db_path())
    store.expire_orphaned_approvals(active_run_ids=())
    from forge_agent.core.scheduler import (
        JobNotFoundError,
        JobScheduler,
        SchedulerError,
        WorkspaceNotAllowedError,
    )

    llm_config = RuntimeLLMConfig(cfg)
    scheduler = JobScheduler(
        store=store,
        settings=cfg,
        default_workspace=str(llm_config.default_workspace),
    )

    def _audit_safe(**kwargs: Any) -> None:
        try:
            from forge_agent.core.audit import record_audit_event

            record_audit_event(store, **kwargs)
        except Exception:
            pass

    async def _audit_async(**kwargs: Any) -> None:
        try:
            from forge_agent.core.audit import record_audit_event

            await asyncio.to_thread(record_audit_event, store, **kwargs)
        except Exception:
            pass

    _AUTH_AUDIT_LIMIT = 5
    _AUTH_AUDIT_WINDOW_SECONDS = 10.0
    _auth_audit_buckets: dict[str, deque[float]] = {}

    def _allow_auth_failure_audit(client_key: str) -> bool:
        now_mono = time.monotonic()
        bucket = _auth_audit_buckets.get(client_key)
        if bucket is None:
            bucket = deque()
            _auth_audit_buckets[client_key] = bucket
        while bucket and now_mono - bucket[0] >= _AUTH_AUDIT_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= _AUTH_AUDIT_LIMIT:
            return False
        bucket.append(now_mono)
        if len(_auth_audit_buckets) > 2048:
            stale = [
                key
                for key, times in _auth_audit_buckets.items()
                if not times or now_mono - times[-1] >= _AUTH_AUDIT_WINDOW_SECONDS
            ]
            for key in stale[:1024]:
                _auth_audit_buckets.pop(key, None)
        return True

    approvals = ApprovalManager(store=store)
    mcp_manager = MCPManager()
    docker_pool = DockerSandboxPool()
    permission_store = PermissionRuleStore(cfg.resolved_db_path().parent / "permissions.json")
    post_hook_store = PostHookStore(cfg.resolved_db_path().parent / "hooks.json")
    eval_runner = EvalRunner(cfg, llm_config=llm_config)
    rate_limiter = TenantRateLimiter(
        rpm_limit=cfg.forge_tenant_rpm_limit,
        tpm_limit=cfg.forge_tenant_tpm_limit,
    )
    telemetry = OTelSpanExporter(
        jsonl_path=cfg.resolved_db_path().parent / "otel_spans.jsonl",
        otlp_endpoint=cfg.forge_otlp_endpoint,
    )
    channels: dict[str, _RunChannel] = {}
    active_run_tasks: dict[str, asyncio.Task[Any]] = {}
    active_session_runs: dict[str, str] = {}
    _session_locks: dict[str, asyncio.Lock] = {}
    _bg_cleanup_tasks: set[asyncio.Task[Any]] = set()
    app_loop: asyncio.AbstractEventLoop | None = None
    shutting_down = False
    eval_channels: dict[str, _EvalChannel] = {}
    active_eval_tasks: dict[str, asyncio.Task[None]] = {}

    def _active_run_for_session(session_id: str) -> str | None:
        rid = active_session_runs.get(session_id)
        if not rid:
            return None
        rtask = active_run_tasks.get(rid)
        if rtask is None or rtask.done():
            active_session_runs.pop(session_id, None)
            if rtask is not None and rtask.done():
                active_run_tasks.pop(rid, None)
            return None
        return rid

    def _get_session_lock(session_id: str) -> asyncio.Lock:
        lock = _session_locks.get(session_id)
        if lock is None:
            lock = asyncio.Lock()
            _session_locks[session_id] = lock
        return lock

    @asynccontextmanager
    async def _session_exclusive(
        session_id: str,
        detail: str = "该会话正在执行其他操作，请等待完成后重试。",
    ) -> AsyncIterator[None]:
        lock = _get_session_lock(session_id)
        if lock.locked():
            raise HTTPException(status_code=409, detail=detail)
        await lock.acquire()
        try:
            yield
        finally:
            lock.release()
            if not lock.locked() and session_id not in active_session_runs and len(_session_locks) > 512:
                _session_locks.pop(session_id, None)

    def _do_begin_shutdown() -> None:
        nonlocal shutting_down
        shutting_down = True
        for ch in list(channels.values()):
            ch.close()
        for ech in list(eval_channels.values()):
            ech.close()
        for rid, t in list(active_run_tasks.items()):
            if not t.done():
                t.cancel()
            approvals.cancel_for_run(rid)
        for t in list(active_eval_tasks.values()):
            if not t.done():
                t.cancel()

    def begin_shutdown() -> None:
        """Immediately unblock open SSE streams and cancel running tasks before uvicorn awaits lifespan exit."""
        nonlocal shutting_down
        shutting_down = True
        if app_loop is not None and app_loop.is_running():
            try:
                if asyncio.get_running_loop() is app_loop:
                    _do_begin_shutdown()
                    return
            except RuntimeError:
                pass
            try:
                app_loop.call_soon_threadsafe(_do_begin_shutdown)
                return
            except RuntimeError:
                pass
        _do_begin_shutdown()
    _favicon_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="8" fill="#c96442"/>'
        '<path d="M17.5 5L8 18h7.5l-1 9L24 14h-7.5l1-9z" fill="#fff"/>'
        "</svg>"
    )
    web_dir = get_web_dir()
    web_index_path = web_dir / "index.html"
    web_eval_path = web_dir / "eval.html"
    repo_root = get_bundle_root()
    data_dir = cfg.resolved_db_path().parent
    user_skills_dir = data_dir / "skills"
    user_mcp_path = data_dir / "mcp_servers.json"

    def _is_secret_path(raw_path: str, resolved_target: Path | None = None) -> bool:
        return _is_denied_secret_path(raw_path, resolved_target, extra_deny_dirs=(data_dir,))

    def _effective_explicit_compact_tokens() -> int:
        fields_set = getattr(cfg, "model_fields_set", set()) or set()
        manual_override = (
            "forge_compact_threshold_tokens" in fields_set
            and "forge_auto_compact_threshold" not in fields_set
        )
        if cfg.forge_auto_compact_threshold and not manual_override:
            return 0
        return max(1000, int(cfg.forge_compact_threshold_tokens or 64000))

    disabled_skills_path = cfg.resolved_db_path().parent / "disabled_skills.json"

    _RECOMMENDED_SKILLS: list[dict[str, Any]] = [
        {
            "name": "git-commit-hygiene",
            "title": "Git 提交规范",
            "description": "审阅 git diff 并生成符合 Conventional Commits 规范的原子提交说明与变更摘要。",
            "tags": ["git", "workflow", "review"],
            "icon": "git",
            "body": "# Git Commit Hygiene SOP\n\n1. 先通过 `run_bash` 执行 `git status` 与 `git diff` 检查所有变更文件。\n2. 确认未误提交密钥（`.env`）、临时日志或无关格式化改动。\n3. 按 `feat|fix|refactor|test|docs(scope): summary` 格式总结核心变更原因与验证结果。",
        },
        {
            "name": "api-security-audit",
            "title": "API 安全审计",
            "description": "针对后端路由系统排查注入、越权、路径穿越、SSRF 与敏感信息泄露风险。",
            "tags": ["security", "api", "audit"],
            "icon": "shield",
            "body": "# API Security Audit Checklist\n\n1. **输入校验与注入**：检查所有 SQL / Shell / 路径参数是否经过严格白名单与转义。\n2. **鉴权与越权**：确认资源读写接口校验租户与归属权。\n3. **密钥与错误脱敏**：严禁在响应体或日志中暴露 API Key、堆栈路径或 `.env` 内容。\n4. 按 `[HIGH]` / `[MEDIUM]` / `[LOW]` 分级输出文件行号与最小修复补丁。",
        },
        {
            "name": "sql-perf-tuning",
            "title": "SQL 慢查询优化",
            "description": "诊断 N+1 查询、缺失复合索引与全表扫描瓶颈，给出可执行索引与改写方案。",
            "tags": ["sql", "database", "perf"],
            "icon": "db",
            "body": "# SQL Performance Tuning SOP\n\n1. 定位循环内查询（N+1）及未使用索引的 `WHERE` / `ORDER BY` / `JOIN` 条件。\n2. 结合表数据量与最左前缀原则设计最小复合索引。\n3. 给出重写后的查询语句与回归验证建议。",
        },
        {
            "name": "refactor-architect",
            "title": "安全增量重构",
            "description": "在测试保护下分步拆解长函数、消除重复逻辑并保持对外接口 100% 向后兼容。",
            "tags": ["refactor", "architecture", "clean-code"],
            "icon": "layers",
            "body": "# Safe Incremental Refactoring SOP\n\n1. 重构前先运行现有测试确保基线全绿；若关键路径缺测试，先补齐行为锁定测试。\n2. 每次只做一个原子重构步骤（提取函数/模块/接口），保持公共签名兼容。\n3. 每步修改后立即复跑 `pytest` 验证零回归。",
        },
    ]

    def _build_skill_registry(workspace: str | None = None) -> SkillRegistry:
        ws_path = Path(workspace).resolve() if workspace else None
        return SkillRegistry(
            default_skill_dirs(
                workspace_root=ws_path,
                extra_dirs=cfg.parsed_skills_dirs(),
                user_skills_dir=user_skills_dir,
            ),
            disabled_skills=load_disabled_skills(disabled_skills_path),
        )

    def _is_user_skill(skill_file: Path) -> bool:
        try:
            skill_file.resolve().relative_to(user_skills_dir.resolve())
            return True
        except ValueError:
            return False

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        nonlocal shutting_down, app_loop
        shutting_down = False
        app_loop = asyncio.get_running_loop()
        from forge_agent.lsp.manager import get_lsp_manager

        get_lsp_manager()
        if cfg.forge_mcp_config.strip():
            mcp_path = Path(cfg.forge_mcp_config.strip())
            if not mcp_path.is_absolute():
                mcp_path = (Path.cwd() / mcp_path).resolve()
            if mcp_path.exists():
                await mcp_manager.connect_from_file(mcp_path)
        if user_mcp_path.exists():
            await mcp_manager.connect_from_file(user_mcp_path)

        # Optionally mount MCP servers declared by enabled plugin bundles. Plugin-provided specs
        # are always attributed to their plugin and forced to require_approval; stdio launches
        # require explicit administrator-side trust (manifest self-claims are ignored) enforced by MCPManager.
        try:
            def _load_plugin_mcp_entries() -> list[dict[str, Any]]:
                from forge_agent.core.plugins import get_plugin_manager

                manager = get_plugin_manager()
                getter = getattr(manager, "enabled_mcp_server_entries", None)
                if callable(getter):
                    return list(getter() or [])
                return []

            for entry in await asyncio.to_thread(_load_plugin_mcp_entries):
                try:
                    config_path = Path(str(entry.get("path") or ""))
                    if not config_path.is_file():
                        continue
                    plugin_id = str(entry.get("plugin_id") or "")
                    plugin_root = entry.get("plugin_root")
                    trusted = entry.get("trusted") is True
                    plugin_connector = getattr(mcp_manager, "connect_plugin_from_file", None)
                    if callable(plugin_connector):
                        await plugin_connector(
                            config_path,
                            plugin_id,
                            trusted=trusted,
                            plugin_root=plugin_root,
                        )
                    else:
                        await mcp_manager.connect_from_file(
                            config_path,
                            plugin_id=plugin_id,
                            plugin_trusted=trusted,
                            plugin_root=plugin_root,
                        )
                except Exception:
                    continue
        except Exception:
            pass

        scheduler_started = False
        if os.environ.get("FORGE_ENABLE_SCHEDULER", "").strip().lower() in {"1", "true", "yes", "on"}:
            scheduler_started = True
            try:
                await scheduler.start()
            except Exception:
                pass

        async def _idle_docker_reaper() -> None:
            while True:
                await asyncio.sleep(120)
                try:
                    await docker_pool.cleanup_idle()
                except Exception:
                    pass

        reaper_task = asyncio.create_task(_idle_docker_reaper())
        try:
            yield
        finally:
            try:
                await asyncio.wait_for(scheduler.stop(), timeout=20.0)
            except BaseException:
                pass
            _do_begin_shutdown()
            reaper_task.cancel()
            try:
                await reaper_task
            except asyncio.CancelledError:
                pass
            pending_tasks = [
                t
                for t in (
                    *list(active_run_tasks.values()),
                    *list(active_eval_tasks.values()),
                    *list(_bg_cleanup_tasks),
                )
                if not t.done()
            ]
            for t in pending_tasks:
                t.cancel()
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)
            active_run_tasks.clear()
            active_session_runs.clear()
            active_eval_tasks.clear()
            _bg_cleanup_tasks.clear()
            for ch in list(channels.values()):
                ch.close()
            for ech in list(eval_channels.values()):
                ech.close()
            await telemetry.aclose()
            try:
                from forge_agent.core.browser_session import get_browser_manager

                await asyncio.wait_for(get_browser_manager().close_all(), timeout=15.0)
            except BaseException:
                pass
            await get_process_manager().kill_all()
            await docker_pool.close_all()
            await mcp_manager.close_all()
            try:
                await get_lsp_manager().close_all()
            except Exception:
                pass

    app = FastAPI(title="ForgeAgent", version=__version__, lifespan=lifespan)
    app.state.settings = cfg
    app.state.store = store
    app.state.approvals = approvals
    app.state.mcp_manager = mcp_manager
    app.state.lsp_manager = get_lsp_manager()
    app.state.docker_pool = docker_pool
    app.state.llm_config = llm_config
    app.state.begin_shutdown = begin_shutdown
    app.state.channels = channels
    app.state.eval_channels = eval_channels
    app.state.active_run_tasks = active_run_tasks
    app.state.active_session_runs = active_session_runs
    app.state.scheduler = scheduler

    _default_safe_hosts = {"127.0.0.1", "localhost", "::1", "test", "testserver"}
    _loopback_hosts = {"127.0.0.1", "localhost", "::1"}
    _extra_allowed_hosts = {
        h.strip().lower() for h in (cfg.forge_allowed_hosts or "").split(",") if h.strip()
    }
    _allowed_hosts = _default_safe_hosts | _extra_allowed_hosts

    def _parse_host_port(host_header: str, default_port: int | None = None) -> tuple[str, int | None]:
        raw = (host_header or "").strip().lower()
        if not raw:
            return "", default_port
        if raw.startswith("["):
            end = raw.find("]")
            if end == -1:
                return raw, default_port
            host = raw[1:end]
            rest = raw[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
        if ":" in raw:
            host, port_s = raw.rsplit(":", 1)
            if port_s.isdigit():
                return host, int(port_s)
        return raw, default_port

    @app.middleware("http")
    async def security_guard_middleware(request: Request, call_next: Any) -> Response:
        req_path = request.url.path
        is_api_path = req_path.startswith("/api/")
        is_docs_path = req_path in {"/openapi.json", "/docs", "/redoc", "/docs/oauth2-redirect"}

        # 1. Optional Bearer / X-Forge-Token authentication. Query-string tokens are
        # intentionally not accepted; /api/health stays public but returns only a
        # minimal liveness payload unless the caller presents a valid token.
        token_authed = False
        if api_token:
            auth_hdr = request.headers.get("authorization", "")
            supplied = (
                auth_hdr[7:].strip()
                if auth_hdr.lower().startswith("bearer ")
                else request.headers.get("x-forge-token", "").strip()
            )
            supplied_valid = bool(supplied) and hmac.compare_digest(supplied, api_token)
            if is_api_path and req_path != "/api/health":
                if not supplied_valid:
                    client_host = request.client.host if request.client else ""
                    if _allow_auth_failure_audit(client_host or "unknown"):
                        await _audit_async(
                            event_type="auth_failed",
                            actor="server",
                            resource=req_path,
                            outcome="denied",
                            detail={
                                "method": request.method,
                                "path": req_path,
                                "reason": "missing_or_invalid_token",
                                "client": client_host,
                            },
                        )
                    return JSONResponse(
                        {"detail": "Unauthorized: missing or invalid ForgeAgent API token."},
                        status_code=401,
                    )
                token_authed = True
            elif is_docs_path:
                if not supplied_valid:
                    return JSONResponse(
                        {"detail": "Unauthorized: missing or invalid ForgeAgent API token."},
                        status_code=401,
                    )
                token_authed = True
            elif req_path == "/api/health" and supplied_valid:
                token_authed = True
        request.state.token_authed = token_authed

        # 2. DNS-Rebinding Host header validation (unless wildcard allowed or token-authenticated)
        req_default_port = 443 if request.url.scheme == "https" else 80
        req_host, req_port = _parse_host_port(request.headers.get("host", ""), req_default_port)
        if "*" not in _allowed_hosts and not token_authed:
            if not req_host or req_host not in _allowed_hosts:
                return JSONResponse(
                    {"detail": f"Blocked missing or untrusted Host header '{req_host}' (DNS rebinding guard)."},
                    status_code=403,
                )

        # 3. Scheme- and Port-aware Cross-Origin CSRF protection on mutating requests when Origin is sent
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = (request.headers.get("origin") or "").strip()
            if origin and "*" not in _allowed_hosts:
                parsed_origin = urlparse(origin)
                origin_host = (parsed_origin.hostname or "").lower()
                origin_scheme = (parsed_origin.scheme or "").lower()
                try:
                    origin_port = parsed_origin.port
                except ValueError:
                    origin_port = None
                if origin_port is None and origin_scheme in {"http", "https"}:
                    origin_port = 443 if origin_scheme == "https" else 80

                is_tauri_origin = (
                    (origin_scheme == "tauri" and origin_host == "localhost")
                    or (origin_scheme in {"http", "https"} and origin_host == "tauri.localhost")
                )
                is_http_origin = origin_scheme in {"http", "https"}
                same_port = bool(
                    is_http_origin
                    and req_port is not None
                    and origin_port is not None
                    and req_port == origin_port
                )
                same_origin_exact = bool(req_host and origin_host == req_host and same_port)
                same_loopback_port = bool(
                    req_host in _loopback_hosts and origin_host in _loopback_hosts and same_port
                )
                explicitly_allowed_host = bool(is_http_origin and origin_host in _extra_allowed_hosts)
                if not (is_tauri_origin or same_origin_exact or same_loopback_port or explicitly_allowed_host):
                    return JSONResponse(
                        {"detail": f"Blocked cross-origin mutating request from '{origin}' (CSRF guard)."},
                        status_code=403,
                    )

        # 4. Hard daily tenant/project USD cost quota for billable LLM-spending endpoints.
        # Runs after authentication and before call_next so an over-quota request never builds
        # an LLM client or creates a run/usage record.
        quota = float(getattr(cfg, "forge_tenant_daily_cost_usd", 0.0) or 0.0)
        if request.method == "POST" and _SPEND_PATH_RE.match(request.url.path) and quota > 0:
            now = datetime.now(timezone.utc)
            day_start = now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()
            spent = float(await asyncio.to_thread(store.sum_usage_cost_since, day_start) or 0.0)
            if spent >= quota - 1e-12:
                await _audit_async(
                    event_type="quota_exceeded",
                    actor="server",
                    resource=request.url.path,
                    outcome="denied",
                    detail={
                        "spent_usd": round(spent, 6),
                        "quota_usd": quota,
                        "tenant_id": request.headers.get("x-tenant-id", "default"),
                    },
                )
                next_utc_midnight = (now + timedelta(days=1)).replace(
                    hour=0, minute=0, second=0, microsecond=0
                )
                retry_after = max(1, int((next_utc_midnight - now).total_seconds()))
                return JSONResponse(
                    {"detail": f"Daily tenant cost quota exceeded: ${spent:.4f} >= ${quota:.4f}."},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )

        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        if not web_index_path.exists():
            return HTMLResponse("<h1>ForgeAgent Web Console missing</h1>", status_code=500)
        return HTMLResponse(
            web_index_path.read_text(encoding="utf-8"),
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Expires": "0",
            },
        )

    @app.get("/assets/workbench.css")
    async def workbench_styles() -> Response:
        return Response(
            (web_dir / "workbench.css").read_bytes(),
            media_type="text/css", headers={"Cache-Control": "no-cache"},
        )

    @app.get("/eval", response_class=HTMLResponse)
    async def eval_studio_page() -> HTMLResponse:
        if not web_eval_path.exists():
            return HTMLResponse("<h1>ForgeAgent Eval Studio missing</h1>", status_code=500)
        return HTMLResponse(
            web_eval_path.read_text(encoding="utf-8"),
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Expires": "0",
            },
        )

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        return Response(content=_favicon_svg, media_type="image/svg+xml")

    @app.get("/api/health")
    async def health(request: Request) -> dict[str, Any]:
        if api_token and not getattr(request.state, "token_authed", False):
            return {"status": "ok", "version": __version__}
        skills = _build_skill_registry()
        return {
            "status": "ok",
            "version": __version__,
            "default_provider": llm_config.provider,
            "default_provider_id": llm_config.effective_default_provider_id(),
            "default_model": llm_config.effective_default_model(),
            "default_base_url": llm_config.effective_base_url(),
            "default_sandbox_mode": cfg.forge_sandbox_mode,
            "has_api_key": llm_config.has_available_llm(),
            "has_available_provider": llm_config.has_available_llm(),
            "providers_count": len(llm_config.providers.list_providers(include_disabled=False)),
            "skills_count": len(skills.list_skills()),
            "mcp_tools_count": len(mcp_manager.list_tools()),
            "explorer_subagent_enabled": cfg.forge_enable_explorer_subagent,
            "desktop_mode": is_desktop_mode(),
            "default_workspace": llm_config.default_workspace,
            "data_dir": str(data_dir),
        }

    @app.get("/api/doctor")
    async def doctor_status(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        skills = _build_skill_registry(str(ws))
        all_skills = skills.list_skills(include_disabled=True)
        enabled_skills = skills.list_skills(include_disabled=False)
        perms = permission_store.load()
        hooks = post_hook_store.load()
        has_docker = shutil.which("docker") is not None
        has_memory = (ws / "FORGE.md").is_file() or (ws / "AGENTS.md").is_file()
        mcp_servers = mcp_manager.status_summary()
        lsp_servers = get_lsp_manager().detect_servers()
        return {
            "version": __version__,
            "runtime": f"Python {platform.python_version()} ({platform.system()})",
            "llm": {
                "provider": llm_config.provider,
                "provider_id": llm_config.effective_default_provider_id(),
                "model": llm_config.effective_default_model(),
                "has_api_key": llm_config.has_available_llm(),
                "providers_count": len(llm_config.providers.list_providers(include_disabled=False)),
            },
            "sessions_count": len(store.list_sessions(include_archived=True)),
            "skills": {"enabled": len(enabled_skills), "total": len(all_skills)},
            "mcp": {
                "connected_servers": sum(
                    1 for s in mcp_servers if s.get("status") in {"connected", "degraded"}
                ),
                "degraded_servers": sum(1 for s in mcp_servers if s.get("status") == "degraded"),
                "error_servers": sum(1 for s in mcp_servers if s.get("status") == "error"),
                "tools": len(mcp_manager.list_tools()),
            },
            "permissions": {"allow": len(perms.allow), "deny": len(perms.deny)},
            "post_hooks": {"builtin": 3, "custom": len(hooks)},
            "lsp": {
                "servers": lsp_servers,
                "active_servers": sum(1 for s in lsp_servers if s.get("active")),
                "detected_languages": [s["language"] for s in lsp_servers if s.get("detected")],
            },
            "workspace": {"path": str(ws), "has_memory": has_memory},
            "docker_available": has_docker,
        }

    # ==================== MULTI-MODEL PROVIDERS API ====================
    def _providers_state_payload() -> dict[str, Any]:
        return {
            "providers": llm_config.providers.list_providers(include_disabled=True),
            "defaultProviderId": llm_config.effective_default_provider_id(),
            "defaultModel": llm_config.effective_default_model(),
            "hasAvailableProvider": llm_config.has_available_llm(),
        }

    @app.get("/api/providers/presets")
    async def get_provider_presets() -> dict[str, Any]:
        return {
            "presets": PROVIDER_PRESETS,
            "quickIds": QUICK_PROVIDER_IDS,
            "categories": PROVIDER_CATEGORIES,
        }

    @app.get("/api/providers")
    async def list_providers() -> dict[str, Any]:
        return _providers_state_payload()

    @app.post("/api/providers")
    async def create_provider(req: CreateProviderRequest) -> dict[str, Any]:
        try:
            created = llm_config.providers.create_provider(
                name=req.name,
                provider_type=req.providerType,
                base_url=req.baseUrl,
                completions_path=req.completionsPath,
                api_key=req.apiKey,
                models=req.models,
                model_limits=req.modelLimits,
                default_model=req.defaultModel,
                enabled=req.enabled,
                is_default=req.isDefault,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"provider": created, **_providers_state_payload()}

    @app.post("/api/providers/fetch-models")
    async def fetch_provider_models(req: FetchProviderModelsRequest) -> dict[str, Any]:
        effective_key = (req.apiKey or "").strip()
        matched_prov = None
        if req.providerId:
            existing = llm_config.providers.get_provider(req.providerId, include_secret=True)
            # Only reuse a saved provider's decrypted API key when targeting the exact same origin
            # (prevents stored-key exfiltration via caller-supplied baseUrl override).
            if existing and same_origin(req.baseUrl, str(existing.get("baseUrl") or "")):
                matched_prov = existing
                if not effective_key:
                    effective_key = str(existing.get("apiKey") or "").strip()
        res = await fetch_remote_models(base_url=req.baseUrl, api_key=effective_key)
        if res.get("ok") and res.get("modelLimits") and matched_prov is not None:
            llm_config.providers.update_provider_model_limits(
                str(matched_prov["id"]),
                res["modelLimits"],
                overwrite_user=False,
                default_source="api_probe",
            )
        return res

    @app.post("/api/providers/probe-model-limits")
    async def probe_provider_model_limits(req: ProbeModelLimitsRequest) -> dict[str, Any]:
        target_url = (req.baseUrl or "").strip()
        target_key = (req.apiKey or "").strip()
        target_model = (req.model or "").strip()
        matched_prov = None
        req_pid = (req.providerId or "").strip()

        if req_pid:
            existing = llm_config.providers.get_provider(req_pid, include_secret=True)
            if not existing:
                raise HTTPException(status_code=404, detail="Provider not found")
            if not target_url:
                target_url = str(existing.get("baseUrl") or "").strip()
            if same_origin(target_url, str(existing.get("baseUrl") or "")):
                matched_prov = existing
                if not target_key:
                    target_key = str(existing.get("apiKey") or "").strip()
            if not target_model:
                target_model = str(existing.get("defaultModel") or "").strip()

        if not target_url or not target_model:
            creds = llm_config.resolve_credentials(provider_id=req_pid or None, model=target_model or None)
            if not target_url:
                target_url = str(creds.get("base_url") or "").strip()
            if not target_key and same_origin(target_url, str(creds.get("base_url") or "")):
                target_key = str(creds.get("api_key") or "").strip()
            if not target_model:
                target_model = str(creds.get("model") or "").strip()
            if matched_prov is None and creds.get("provider_id"):
                cand = llm_config.providers.get_provider(str(creds["provider_id"]), include_secret=False)
                if cand and same_origin(target_url, str(cand.get("baseUrl") or "")):
                    matched_prov = cand

        if not target_model:
            raise HTTPException(status_code=400, detail="请先指定模型名称后再探测上限。")
        if target_url:
            ok_url, url_err = validate_provider_url(target_url)
            if not ok_url:
                raise HTTPException(status_code=400, detail=url_err)

        limits = await ensure_model_limits(
            target_model,
            base_url=target_url,
            api_key=target_key,
            timeout=6.0,
            force_refresh=bool(req.forceRefresh),
        )
        probed_raw = get_model_limits_registry().get_probed_limits(target_model, base_url=target_url)
        persist_lim = probed_raw if probed_raw is not None else (limits if limits.source == "api_probe" else None)
        if persist_lim is not None and matched_prov is not None:
            llm_config.providers.update_provider_model_limits(
                str(matched_prov["id"]),
                {target_model: persist_lim.to_storage_dict()},
                overwrite_user=False,
                default_source="api_probe",
                sync_to_registry=bool(matched_prov.get("enabled")),
            )
        compact_info = describe_compact_threshold(
            target_model,
            explicit_tokens=_effective_explicit_compact_tokens(),
            ratio=cfg.forge_compact_threshold_ratio,
            base_url=target_url,
            limits=limits,
        )
        return {
            "ok": limits.source in {"api_probe", "error_calibrated", "user_override"},
            "model": target_model,
            "baseUrl": target_url,
            "limits": limits.to_dict(),
            "compactThresholdInfo": compact_info,
            "message": (
                f"已从 API 读取 {target_model} 上限"
                if limits.source == "api_probe"
                else (
                    f"使用已校准/手动指定的 {target_model} 上限（{limits.source}）"
                    if limits.source in {"user_override", "error_calibrated"}
                    else f"该 API 未返回 {target_model} 的上下文/输出字段，当前使用兜底估算，可在下方手动填写覆盖。"
                )
            ),
        }

    @app.patch("/api/providers/{provider_id}/model-limits")
    async def patch_provider_model_limits(
        provider_id: str, req: UpdateProviderModelLimitsRequest
    ) -> dict[str, Any]:
        prov = llm_config.providers.get_provider(provider_id)
        if not prov:
            raise HTTPException(status_code=404, detail="Provider not found")
        if req.clear:
            updated = llm_config.providers.update_provider_model_limits(
                provider_id, {}, clear_models=[req.model], overwrite_user=True, sync_to_registry=False
            )
            prov_url = str(prov.get("baseUrl") or "")
            get_model_limits_registry().evict_model(prov_url, req.model)
            llm_config.providers.sync_url_limits_to_registry(prov_url)
        else:
            entry: dict[str, Any] = {"source": "user_override", "detail": "manual override"}
            if req.contextWindow is not None:
                entry["contextWindow"] = req.contextWindow
            if req.maxInputTokens is not None:
                entry["maxInputTokens"] = req.maxInputTokens
            if req.maxOutputTokens is not None:
                entry["maxOutputTokens"] = req.maxOutputTokens
            if len(entry) <= 2:
                raise HTTPException(status_code=400, detail="请至少填写上下文窗口、最大输入或最大输出中的一项。")
            updated = llm_config.providers.update_provider_model_limits(
                provider_id,
                {req.model: entry},
                overwrite_user=True,
                merge_partial=True,
                default_source="user_override",
            )
        return {"provider": updated, **_providers_state_payload()}

    @app.put("/api/providers/{provider_id}")
    async def update_provider(provider_id: str, req: UpdateProviderRequest) -> dict[str, Any]:
        try:
            updated = llm_config.providers.update_provider(
                provider_id,
                name=req.name,
                provider_type=req.providerType,
                base_url=req.baseUrl,
                completions_path=req.completionsPath,
                api_key=req.apiKey,
                clear_api_key=req.clearApiKey,
                models=req.models,
                model_limits=req.modelLimits,
                default_model=req.defaultModel,
                enabled=req.enabled,
                is_default=req.isDefault,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not updated:
            raise HTTPException(status_code=404, detail="Provider not found")
        return {"provider": updated, **_providers_state_payload()}

    @app.delete("/api/providers/{provider_id}")
    async def delete_provider(provider_id: str) -> dict[str, Any]:
        ok = llm_config.providers.delete_provider(provider_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Provider not found")
        return {"id": provider_id, "status": "deleted", **_providers_state_payload()}

    @app.post("/api/providers/{provider_id}/test")
    async def test_provider(provider_id: str, req: TestProviderRequest | None = None) -> dict[str, Any]:
        prov = llm_config.providers.get_provider(provider_id, include_secret=True)
        if not prov:
            raise HTTPException(status_code=404, detail="Provider not found")
        chosen_model = (req.model if (req and req.model) else "") or prov.get("defaultModel") or (
            prov["models"][0] if prov.get("models") else ""
        )
        res = await probe_provider_connection(
            base_url=prov["baseUrl"],
            completions_path=prov["completionsPath"],
            api_key=prov.get("apiKey") or "",
            model=chosen_model,
            provider_type=prov["providerType"],
        )
        if res.get("ok"):
            probed_model = str(res.get("model") or chosen_model or "").strip()
            prov_url = str(prov.get("baseUrl") or "").strip()
            prov_key = str(prov.get("apiKey") or "").strip()
            limits_obj: ModelLimits | None = None
            raw_res_limits = res.get("modelLimits")
            if isinstance(raw_res_limits, dict):
                parsed_single = ModelLimits.from_dict(
                    raw_res_limits,
                    model=probed_model,
                    base_url=prov_url,
                    default_source="api_probe",
                )
                if parsed_single is not None:
                    limits_obj = parsed_single
                elif probed_model and isinstance(raw_res_limits.get(probed_model), dict):
                    limits_obj = ModelLimits.from_dict(
                        raw_res_limits[probed_model],
                        model=probed_model,
                        base_url=prov_url,
                        default_source="api_probe",
                    )
                elif chosen_model and isinstance(raw_res_limits.get(chosen_model), dict):
                    limits_obj = ModelLimits.from_dict(
                        raw_res_limits[chosen_model],
                        model=chosen_model,
                        base_url=prov_url,
                        default_source="api_probe",
                    )
            if limits_obj is None and probed_model:
                try:
                    limits_obj = await ensure_model_limits(
                        probed_model,
                        base_url=prov_url,
                        api_key=prov_key,
                        timeout=3.5,
                    )
                except Exception:
                    limits_obj = None
            if (
                limits_obj is not None
                and limits_obj.source == "fallback_estimate"
                and chosen_model
                and chosen_model != probed_model
            ):
                alt_lim = resolve_model_limits(chosen_model, base_url=prov_url)
                if alt_lim.source != "fallback_estimate":
                    limits_obj = alt_lim
            if limits_obj is not None:
                reg = get_model_limits_registry()
                probed_direct = (
                    reg.get_probed_limits(probed_model or chosen_model, base_url=prov_url)
                    or (reg.get_probed_limits(chosen_model, base_url=prov_url) if chosen_model else None)
                )
                persist_lim = (
                    probed_direct
                    if probed_direct is not None
                    else (limits_obj if limits_obj.source == "api_probe" else None)
                )
                if persist_lim is not None:
                    persist_map: dict[str, Any] = {}
                    if probed_model:
                        persist_map[probed_model] = persist_lim.to_storage_dict()
                    if chosen_model and chosen_model != probed_model:
                        persist_map[chosen_model] = persist_lim.to_storage_dict()
                    if persist_map:
                        llm_config.providers.update_provider_model_limits(
                            provider_id,
                            persist_map,
                            overwrite_user=False,
                            default_source="api_probe",
                            sync_to_registry=bool(prov.get("enabled")),
                        )
                resolved_eff = resolve_model_limits(probed_model or chosen_model, base_url=prov_url)
                if (
                    resolved_eff.source not in {"user_override", "error_calibrated"}
                    and chosen_model
                    and chosen_model != probed_model
                ):
                    alt_eff = resolve_model_limits(chosen_model, base_url=prov_url)
                    if alt_eff.source in {"user_override", "error_calibrated"}:
                        resolved_eff = alt_eff
                effective_limits = (
                    resolved_eff
                    if resolved_eff.source in {"user_override", "error_calibrated"}
                    else limits_obj
                )
                compact_info = describe_compact_threshold(
                    probed_model or chosen_model,
                    explicit_tokens=_effective_explicit_compact_tokens(),
                    ratio=cfg.forge_compact_threshold_ratio,
                    base_url=prov_url,
                    limits=effective_limits,
                )
                res = {
                    **res,
                    "modelLimits": effective_limits.to_dict(),
                    "compactThresholdInfo": compact_info,
                }
        return {"providerId": provider_id, **res}

    @app.get("/api/config/llm")
    async def get_llm_config() -> dict[str, Any]:
        return llm_config.to_public_dict()

    @app.post("/api/config/llm")
    async def update_llm_config(req: UpdateLLMConfigRequest) -> dict[str, Any]:
        try:
            return llm_config.update(
                provider=req.provider,
                provider_id=req.provider_id,
                base_url=req.base_url,
                model=req.model,
                api_key=req.api_key,
                clear_api_key=req.clear_api_key,
                temperature=req.temperature,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/config/llm/test")
    async def test_llm_config(req: TestLLMConfigRequest) -> dict[str, Any]:
        return await llm_config.test_connection(
            provider=req.provider,
            base_url=req.base_url,
            model=req.model,
            api_key=req.api_key,
        )

    @app.get("/api/config/settings")
    async def get_global_settings() -> dict[str, Any]:
        return llm_config.to_full_settings_dict()

    @app.post("/api/config/settings")
    async def update_global_settings(req: UpdateGlobalSettingsRequest) -> dict[str, Any]:
        try:
            updates = req.model_dump(exclude_none=True)
            if "max_output_tokens" in req.model_fields_set and req.max_output_tokens is None:
                updates["max_output_tokens"] = None
            updated = llm_config.update_full_settings(updates)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        # Live-apply governance & telemetry limits without restarting the server
        rate_limiter.update_limits(
            rpm_limit=cfg.forge_tenant_rpm_limit,
            tpm_limit=cfg.forge_tenant_tpm_limit,
        )
        telemetry.otlp_endpoint = cfg.forge_otlp_endpoint
        scheduler.default_workspace = str(llm_config.default_workspace)
        return updated

    @app.get("/api/capabilities")
    async def capabilities(workspace: str | None = None) -> dict[str, Any]:
        skills = _build_skill_registry(workspace)
        all_skills = skills.list_skills(include_disabled=True)
        resolved_tools_fn = getattr(mcp_manager, "resolved_tools", None)
        mcp_tools_payload = (
            resolved_tools_fn()
            if callable(resolved_tools_fn)
            else [
                {
                    "server": t.server_name,
                    "name": t.name,
                    "qualified_name": t.qualified_name,
                    "description": t.description,
                    "read_only": t.read_only,
                }
                for t in mcp_manager.list_tools()
            ]
        )
        return {
            "skills": [
                {
                    **s.to_dict(),
                    "editable": _is_user_skill(s.skill_file),
                    "enabled": skills.is_enabled(s.name),
                }
                for s in all_skills
            ],
            "mcp_servers": mcp_manager.status_summary(),
            "mcp_tools": mcp_tools_payload,
            "explorer_subagent_enabled": cfg.forge_enable_explorer_subagent,
        }

    @app.get("/api/skills")
    async def list_skills(workspace: str | None = None) -> dict[str, Any]:
        skills = _build_skill_registry(workspace)
        all_skills = skills.list_skills(include_disabled=True)
        installed_names = {s.name for s in all_skills}
        return {
            "skills": [
                {
                    **s.to_dict(),
                    "editable": _is_user_skill(s.skill_file),
                    "enabled": skills.is_enabled(s.name),
                }
                for s in all_skills
            ],
            "recommended": [
                tpl for tpl in _RECOMMENDED_SKILLS if tpl["name"] not in installed_names
            ],
        }

    @app.patch("/api/skills/{name}/toggle")
    async def toggle_skill(name: str, req: ToggleSkillRequest) -> dict[str, Any]:
        slug = name.strip().lower()
        disabled = load_disabled_skills(disabled_skills_path)
        if req.enabled:
            disabled.discard(slug)
        else:
            disabled.add(slug)
        save_disabled_skills(disabled_skills_path, disabled)
        return {"name": slug, "enabled": req.enabled}

    @app.get("/api/skills/{name}")
    async def get_skill_detail(name: str, workspace: str | None = None) -> dict[str, Any]:
        skills = await asyncio.to_thread(_build_skill_registry, workspace)
        try:
            meta, body, extras = skills.load_skill_body(name, allow_disabled=True)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            "skill": {
                **meta.to_dict(),
                "editable": _is_user_skill(meta.skill_file),
                "enabled": skills.is_enabled(meta.name),
                "body": body,
                "resources": extras,
            }
        }

    @app.post("/api/skills")
    async def save_skill(req: SaveSkillRequest) -> dict[str, Any]:
        slug = req.name.strip().lower()
        if not _SKILL_SLUG_RE.match(slug):
            raise HTTPException(
                status_code=400,
                detail="Skill name must be lowercase alphanumeric with '-' or '_' (e.g. 'sql-tuning').",
            )
        tags_clean = [re.sub(r"[\r\n]+", " ", t).strip() for t in req.tags if t and t.strip()]
        desc_clean = re.sub(r"[\r\n]+", " ", req.description).strip()
        fm_yaml = yaml.safe_dump(
            {"name": slug, "description": desc_clean, "tags": tags_clean},
            sort_keys=False,
            allow_unicode=True,
        ).strip()
        md_content = f"---\n{fm_yaml}\n---\n\n{req.body.strip()}\n"
        try:
            target_dir = resolve_safe_path(user_skills_dir.resolve(), slug)
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / "SKILL.md").write_text(md_content, encoding="utf-8")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to save skill: {exc}") from exc

        skills = await asyncio.to_thread(_build_skill_registry)
        meta, body, extras = skills.load_skill_body(slug, allow_disabled=True)
        return {
            "skill": {
                **meta.to_dict(),
                "editable": True,
                "enabled": skills.is_enabled(meta.name),
                "body": body,
                "resources": extras,
            }
        }

    @app.delete("/api/skills/{name}")
    async def delete_skill(name: str) -> dict[str, Any]:
        slug = name.strip().lower()
        if not _SKILL_SLUG_RE.match(slug):
            raise HTTPException(status_code=400, detail="Invalid skill name.")
        target_dir = (user_skills_dir / slug).resolve()
        try:
            target_dir.relative_to(user_skills_dir.resolve())
        except ValueError as exc:
            raise HTTPException(status_code=403, detail="Forbidden path.") from exc
        if not target_dir.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Custom skill '{slug}' not found (built-in skills cannot be deleted).",
            )
        try:
            shutil.rmtree(target_dir)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to delete skill: {exc}") from exc
        return {"name": slug, "status": "deleted"}

    # ==================== PLUGIN BUNDLES (v0.66.0) ====================
    def _plugin_allowed_roots() -> list[Path]:
        from forge_agent.core.plugins import get_plugin_manager

        explicit = os.environ.get("FORGE_PLUGIN_ALLOWED_ROOTS", "").strip()
        candidates: list[Path] = []
        if explicit:
            for item in explicit.split(os.pathsep):
                cleaned = item.strip()
                if cleaned:
                    candidates.append(Path(cleaned))
        else:
            try:
                candidates.append(Path(get_plugin_manager().data_dir))
            except Exception:
                pass
            staging = os.environ.get("FORGE_PLUGIN_STAGING_DIR", "").strip()
            if staging:
                candidates.append(Path(staging))
            try:
                candidates.append(Path(llm_config.default_workspace))
            except Exception:
                pass
            # Staging/upload sources commonly live under the OS temp directory
            # (including pytest tmp_path and zip extraction directories).
            candidates.append(Path(tempfile.gettempdir()))
        roots: list[Path] = []
        seen: set[str] = set()
        for item in candidates:
            try:
                if not item.exists() or not item.is_dir():
                    continue
                resolved = item.resolve()
            except (OSError, ValueError, RuntimeError):
                continue
            key = str(resolved).lower()
            if key in seen:
                continue
            seen.add(key)
            roots.append(resolved)
        return roots

    def _plugin_source_path(raw_path: str) -> Path:
        cleaned = raw_path.strip()
        if not cleaned:
            raise HTTPException(status_code=400, detail="Plugin path is required.")
        if "\x00" in cleaned or any(ord(ch) < 32 for ch in cleaned):
            raise HTTPException(status_code=400, detail="Plugin path contains control characters.")
        # Normalize '/' to '\\' before UNC detection so mixed-slash forms such as
        # `\/attacker/share` and `/\attacker/share` cannot bypass the check.
        normalized_slashes = cleaned.replace("/", "\\")
        if normalized_slashes.startswith("\\\\"):
            raise HTTPException(
                status_code=403,
                detail="UNC plugin paths are not allowed.",
            )
        from forge_agent.core.plugins import (
            PluginError,
            PluginSecurityError,
            resolve_plugin_path_within_root,
        )

        roots = _plugin_allowed_roots()
        if not roots:
            raise HTTPException(
                status_code=403,
                detail="No allowed plugin staging/workspace roots are configured.",
            )
        failures: list[tuple[int, BaseException]] = []
        for root in roots:
            try:
                return resolve_plugin_path_within_root(root, cleaned, must_exist=True)
            except PluginSecurityError as exc:
                failures.append((403, exc))
            except PluginError as exc:
                failures.append((400, exc))
            except (OSError, ValueError, RuntimeError) as exc:
                failures.append((400, exc))
        for status, exc in failures:
            if status == 400 and "not found" in str(exc).lower():
                raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc
        if failures and all(status == 400 for status, _ in failures):
            raise HTTPException(status_code=400, detail=redact_text(str(failures[0][1]))) from failures[0][1]
        raise HTTPException(
            status_code=403,
            detail="Plugin path must stay within an allowed plugin staging/workspace root.",
        )

    def _plugin_precheck_package(candidate: Path) -> None:
        from forge_agent.core.plugins import PLUGIN_MANIFEST_FILENAME

        if candidate.is_dir():
            manifest = candidate / PLUGIN_MANIFEST_FILENAME
            if manifest.is_symlink() or not manifest.is_file():
                raise HTTPException(
                    status_code=400,
                    detail="Missing required 'forge-plugin.json' manifest at the plugin root.",
                )
            return
        if candidate.is_file():
            if candidate.suffix.lower() != ".zip":
                raise HTTPException(
                    status_code=400,
                    detail="Unsupported plugin source file (expected a .zip archive).",
                )
            try:
                with zipfile.ZipFile(candidate) as zf:
                    names: list[str] = []
                    for raw_name in zf.namelist():
                        norm = raw_name.replace("\\", "/")
                        while norm.startswith("./"):
                            norm = norm[2:]
                        if norm and not norm.endswith("/"):
                            names.append(norm)
            except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail=redact_text(f"Invalid plugin archive: {exc}")[:2000],
                ) from exc
            if PLUGIN_MANIFEST_FILENAME in names:
                return
            top_dirs = {name.split("/", 1)[0] for name in names if "/" in name}
            if len(top_dirs) == 1:
                only = next(iter(top_dirs))
                if f"{only}/{PLUGIN_MANIFEST_FILENAME}" in names:
                    return
            raise HTTPException(
                status_code=400,
                detail=(
                    "Plugin archive must contain 'forge-plugin.json' at its root "
                    "or inside a single top-level directory."
                ),
            )
        raise HTTPException(
            status_code=400,
            detail="Plugin source must be a directory or .zip archive.",
        )

    def _plugin_error_detail(exc: BaseException, fallback: str) -> str:
        return redact_text(str(exc)).strip()[:2000] or fallback

    def _plugin_security_error_response(exc: BaseException) -> JSONResponse:
        detail = _plugin_error_detail(exc, "Plugin security audit failed.")
        raw_errors = getattr(exc, "errors", None)
        if isinstance(raw_errors, (list, tuple, set)):
            error_items = list(raw_errors)
        elif raw_errors:
            error_items = [raw_errors]
        else:
            error_items = []
        errors = [
            redact_text(str(item)).strip()[:1000]
            for item in error_items
            if str(item).strip()
        ]
        if not errors:
            errors = [detail]
        return JSONResponse(
            status_code=403,
            content={"detail": detail, "errors": errors},
        )

    def _plugin_is_not_found(exc: BaseException) -> bool:
        if isinstance(exc, KeyError):
            return True
        msg = str(exc).lower()
        return any(
            token in msg
            for token in (
                "not found",
                "unknown plugin",
                "no such plugin",
                "does not exist",
                "not installed",
            )
        )

    @app.get("/api/plugins")
    async def list_plugins() -> dict[str, Any]:
        from forge_agent.core.plugins import get_plugin_manager

        manager = get_plugin_manager()
        plugins = redact_value(await asyncio.to_thread(manager.list_plugins))
        return {"plugins": plugins, "count": len(plugins)}

    @app.post("/api/plugins/verify")
    async def verify_plugin(req: PluginVerifyRequest | None = None) -> dict[str, Any]:
        from forge_agent.core.plugins import PluginError, PluginSecurityError, get_plugin_manager

        raw_path = req.path if req is not None else ""
        candidate = _plugin_source_path(raw_path)
        _plugin_precheck_package(candidate)
        manager = get_plugin_manager()
        try:
            audit = await asyncio.to_thread(manager.verify, candidate)
        except PluginSecurityError as exc:
            raise HTTPException(
                status_code=403,
                detail=_plugin_error_detail(exc, "Plugin security audit failed."),
            ) from exc
        except PluginError as exc:
            raise HTTPException(
                status_code=400,
                detail=_plugin_error_detail(exc, "Plugin verification failed."),
            ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=400,
                detail=redact_text(f"Plugin verification failed: {exc}"),
            ) from exc
        return redact_value(audit.to_dict())

    @app.post("/api/plugins/install")
    async def install_plugin(req: PluginInstallRequest | None = None) -> Any:
        from forge_agent.core.plugins import PluginError, PluginSecurityError, get_plugin_manager

        raw_path = req.path if req is not None else ""
        force = bool(req.force) if req is not None else False
        candidate = _plugin_source_path(raw_path)
        _plugin_precheck_package(candidate)
        manager = get_plugin_manager()
        try:
            plugin = await asyncio.to_thread(manager.install, candidate, force=force)
        except PluginSecurityError as exc:
            return _plugin_security_error_response(exc)
        except PluginError as exc:
            raise HTTPException(
                status_code=400,
                detail=_plugin_error_detail(exc, "Plugin installation failed."),
            ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=400,
                detail=redact_text(f"Plugin installation failed: {exc}"),
            ) from exc
        return redact_value(plugin)

    @app.post("/api/plugins/{plugin_id}/toggle")
    async def toggle_plugin(
        plugin_id: str,
        req: PluginToggleRequest | None = None,
    ) -> dict[str, Any]:
        from forge_agent.core.plugins import PluginError, get_plugin_manager

        pid = plugin_id.strip()
        safe_id = redact_text(pid)[:128]
        if not pid:
            raise HTTPException(status_code=400, detail="Plugin id is required.")
        manager = get_plugin_manager()
        try:
            existing = await asyncio.to_thread(manager.get_plugin, pid)
        except KeyError:
            existing = None
        except PluginError as exc:
            if _plugin_is_not_found(exc):
                existing = None
            else:
                raise HTTPException(
                    status_code=400,
                    detail=_plugin_error_detail(exc, "Plugin lookup failed."),
                ) from exc
        if not existing:
            raise HTTPException(status_code=404, detail=f"Plugin '{safe_id}' not found.")
        enabled = None if req is None else req.enabled
        try:
            plugin = await asyncio.to_thread(manager.toggle, pid, enabled)
        except KeyError as exc:
            raise HTTPException(
                status_code=404,
                detail=f"Plugin '{safe_id}' not found.",
            ) from exc
        except PluginError as exc:
            if _plugin_is_not_found(exc):
                raise HTTPException(
                    status_code=404,
                    detail=f"Plugin '{safe_id}' not found.",
                ) from exc
            raise HTTPException(
                status_code=400,
                detail=_plugin_error_detail(exc, "Plugin toggle failed."),
            ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=400,
                detail=redact_text(f"Plugin toggle failed: {exc}"),
            ) from exc
        if not plugin:
            raise HTTPException(status_code=404, detail=f"Plugin '{safe_id}' not found.")
        if not plugin.get("enabled", False):
            disconnect = getattr(mcp_manager, "disconnect_plugin_servers", None)
            if callable(disconnect):
                try:
                    await disconnect(pid)
                except Exception:
                    pass
        return redact_value(plugin)

    @app.delete("/api/plugins/{plugin_id}")
    async def delete_plugin(plugin_id: str) -> dict[str, Any]:
        from forge_agent.core.plugins import PluginError, get_plugin_manager

        pid = plugin_id.strip()
        safe_id = redact_text(pid)[:128]
        if not pid:
            raise HTTPException(status_code=400, detail="Plugin id is required.")
        manager = get_plugin_manager()
        disconnect = getattr(mcp_manager, "disconnect_plugin_servers", None)
        if callable(disconnect):
            try:
                await disconnect(pid)
            except Exception:
                pass
        try:
            removed = await asyncio.to_thread(manager.remove, pid)
        except KeyError as exc:
            raise HTTPException(
                status_code=404,
                detail=f"Plugin '{safe_id}' not found.",
            ) from exc
        except PluginError as exc:
            if _plugin_is_not_found(exc):
                raise HTTPException(
                    status_code=404,
                    detail=f"Plugin '{safe_id}' not found.",
                ) from exc
            raise HTTPException(
                status_code=400,
                detail=_plugin_error_detail(exc, "Plugin removal failed."),
            ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=400,
                detail=redact_text(f"Plugin removal failed: {exc}"),
            ) from exc
        if not removed:
            raise HTTPException(status_code=404, detail=f"Plugin '{safe_id}' not found.")
        return {"removed": True, "id": safe_id}

    # ==================== PERSISTENT SCHEDULER (v0.67.0) ====================
    def _schedule_error_detail(exc: BaseException, fallback: str = "Schedule operation failed.") -> str:
        return redact_text(str(exc)).strip()[:2000] or fallback

    def _schedule_is_not_found(exc: BaseException) -> bool:
        if isinstance(exc, (JobNotFoundError, KeyError)):
            return True
        return "not found" in str(exc).lower()

    def _validate_schedule_workspace(raw_ws: str) -> Path:
        from forge_agent.core.scheduler import (
            ScheduleValidationError,
            WorkspaceNotAllowedError,
            validate_scheduler_workspace,
        )

        try:
            return validate_scheduler_workspace(
                raw_ws,
                settings=cfg,
                store=store,
                extra_roots=[llm_config.default_workspace],
            )
        except WorkspaceNotAllowedError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except (ScheduleValidationError, OSError, ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc

    @app.get("/api/schedules")
    async def list_schedules() -> dict[str, Any]:
        def _collect_schedules() -> list[dict[str, Any]]:
            schedules = list(scheduler.list_jobs() or [])
            latest_by_job: dict[str, dict[str, Any]] = {}
            all_preloaded = bool(schedules) and all(
                isinstance(job, dict) and "last_run" in job for job in schedules
            )
            if not all_preloaded:
                bulk_getter = getattr(store, "get_latest_job_runs", None)
                if callable(bulk_getter):
                    try:
                        latest_by_job = bulk_getter([str(j.get("id") or "") for j in schedules])
                    except Exception:
                        latest_by_job = {}
            enriched: list[dict[str, Any]] = []
            for job in schedules:
                item = dict(job)
                job_id = str(item.get("id") or "")
                preloaded = item.get("last_run") if isinstance(item.get("last_run"), dict) else None
                latest = preloaded or latest_by_job.get(job_id)
                if latest is None and not all_preloaded:
                    try:
                        runs = scheduler.list_runs(job_id, limit=1)
                        latest = runs[0] if runs else None
                    except Exception:
                        latest = None
                if isinstance(latest, dict):
                    item["last_run"] = {
                        "id": latest.get("id"),
                        "status": latest.get("status"),
                        "started_at": latest.get("started_at"),
                        "finished_at": latest.get("finished_at"),
                        "cost_usd": float(latest.get("cost_usd") or 0.0),
                        "total_tokens": int(latest.get("total_tokens") or 0),
                        "summary": str(latest.get("summary") or ""),
                        "error": str(latest.get("error") or ""),
                    }
                else:
                    item["last_run"] = None
                enriched.append(item)
            return enriched

        schedules = await asyncio.to_thread(_collect_schedules)
        return {"schedules": schedules, "count": len(schedules)}

    @app.post("/api/schedules")
    async def create_schedule(req: ScheduleCreateRequest) -> dict[str, Any]:
        ws = _validate_schedule_workspace(req.workspace)
        name = req.name.strip() or f"{req.job_type}-job"
        try:
            return await asyncio.to_thread(
                scheduler.create_job,
                name,
                str(ws),
                req.cron_expr,
                req.job_type,
                req.payload,
                enabled=req.enabled,
                max_cost_usd=req.max_cost_usd,
                daily_budget_usd=req.daily_budget_usd,
                permission_mode=req.permission_mode,
            )
        except HTTPException:
            raise
        except (PermissionError, WorkspaceNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except (SchedulerError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc

    @app.get("/api/schedules/{job_id}")
    async def get_schedule(job_id: str) -> dict[str, Any]:
        job = await asyncio.to_thread(scheduler.get_job, job_id)
        if job is None:
            raise HTTPException(
                status_code=404,
                detail=f"Schedule '{redact_text(job_id)[:128]}' not found.",
            )
        return job

    @app.patch("/api/schedules/{job_id}")
    async def update_schedule(job_id: str, req: ScheduleUpdateRequest) -> dict[str, Any]:
        changes = {
            key: value
            for key, value in req.model_dump(exclude_unset=True).items()
            if value is not None
        }
        if not changes:
            job = await asyncio.to_thread(scheduler.get_job, job_id)
            if job is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"Schedule '{redact_text(job_id)[:128]}' not found.",
                )
            return job
        try:
            job = await asyncio.to_thread(scheduler.update_job, job_id, **changes)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
        except (PermissionError, WorkspaceNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=_schedule_error_detail(exc)) from exc
        except (SchedulerError, ValueError) as exc:
            if _schedule_is_not_found(exc):
                raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
            raise HTTPException(status_code=400, detail=_schedule_error_detail(exc)) from exc
        if job is None:
            raise HTTPException(
                status_code=404,
                detail=f"Schedule '{redact_text(job_id)[:128]}' not found.",
            )
        return job

    @app.delete("/api/schedules/{job_id}")
    async def delete_schedule(job_id: str) -> dict[str, Any]:
        safe_id = redact_text(job_id)[:128]
        try:
            deleted = await asyncio.to_thread(scheduler.delete_job, job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
        except (PermissionError, WorkspaceNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=_schedule_error_detail(exc)) from exc
        except (SchedulerError, ValueError) as exc:
            if _schedule_is_not_found(exc):
                raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
            raise HTTPException(status_code=400, detail=_schedule_error_detail(exc)) from exc
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Schedule '{safe_id}' not found.")
        return {"deleted": True, "id": safe_id}

    @app.post("/api/schedules/{job_id}/pause")
    async def pause_schedule(job_id: str) -> dict[str, Any]:
        try:
            job = await asyncio.to_thread(scheduler.pause_job, job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
        except (PermissionError, WorkspaceNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=_schedule_error_detail(exc)) from exc
        except (SchedulerError, ValueError) as exc:
            if _schedule_is_not_found(exc):
                raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
            raise HTTPException(status_code=400, detail=_schedule_error_detail(exc)) from exc
        if job is None:
            raise HTTPException(status_code=404, detail=f"Schedule '{redact_text(job_id)[:128]}' not found.")
        return job

    @app.post("/api/schedules/{job_id}/resume")
    async def resume_schedule(job_id: str) -> dict[str, Any]:
        try:
            job = await asyncio.to_thread(scheduler.resume_job, job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
        except (PermissionError, WorkspaceNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=_schedule_error_detail(exc)) from exc
        except (SchedulerError, ValueError) as exc:
            if _schedule_is_not_found(exc):
                raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
            raise HTTPException(status_code=400, detail=_schedule_error_detail(exc)) from exc
        if job is None:
            raise HTTPException(status_code=404, detail=f"Schedule '{redact_text(job_id)[:128]}' not found.")
        return job

    @app.post("/api/schedules/{job_id}/run-now")
    async def run_schedule_now(job_id: str) -> dict[str, Any]:
        try:
            run = await scheduler.run_now(job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
        except (PermissionError, WorkspaceNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=_schedule_error_detail(exc)) from exc
        except (SchedulerError, ValueError) as exc:
            if _schedule_is_not_found(exc):
                raise HTTPException(status_code=404, detail=_schedule_error_detail(exc, "Schedule not found.")) from exc
            raise HTTPException(status_code=400, detail=_schedule_error_detail(exc)) from exc
        if run is None:
            raise HTTPException(status_code=404, detail=f"Schedule '{redact_text(job_id)[:128]}' not found.")
        return run

    @app.get("/api/schedules/{job_id}/runs")
    async def list_schedule_runs(job_id: str, limit: int = 20) -> dict[str, Any]:
        job = await asyncio.to_thread(scheduler.get_job, job_id)
        if job is None:
            raise HTTPException(status_code=404, detail=f"Schedule '{redact_text(job_id)[:128]}' not found.")
        safe_limit = max(1, min(200, int(limit)))
        runs = await asyncio.to_thread(scheduler.list_runs, job_id, safe_limit)
        return {
            "job_id": redact_text(job_id)[:128],
            "runs": runs,
            "count": len(runs),
        }

    # ==================== HASH-CHAINED AUDIT LEDGER (v0.68.0) ====================
    def _audit_filters(
        *,
        event_type: str,
        session_id: str,
        actor: str,
        outcome: str,
        since: str,
        until: str,
    ) -> dict[str, str | None]:
        return {
            "event_type": event_type.strip() or None,
            "session_id": session_id.strip() or None,
            "actor": actor.strip() or None,
            "outcome": outcome.strip() or None,
            "since": since.strip() or None,
            "until": until.strip() or None,
        }

    @app.get("/api/audit")
    async def list_audit(
        event_type: str = "",
        session_id: str = "",
        actor: str = "",
        outcome: str = "",
        since: str = "",
        until: str = "",
        limit: int = 50,
        offset: int = 0,
        ascending: bool = False,
    ) -> dict[str, Any]:
        lim = max(1, min(int(limit), 500))
        off = max(0, int(offset))
        filters = _audit_filters(
            event_type=event_type,
            session_id=session_id,
            actor=actor,
            outcome=outcome,
            since=since,
            until=until,
        )
        entries = await asyncio.to_thread(
            lambda: store.list_audit_entries(
                **filters,
                limit=lim,
                offset=off,
                ascending=bool(ascending),
            )
        )
        total = await asyncio.to_thread(
            lambda: store.count_audit_entries(**filters)
        )
        entries = entries or []
        return {
            "entries": entries,
            "count": len(entries),
            "total": int(total or 0),
            "limit": lim,
            "offset": off,
        }

    @app.get("/api/audit/verify")
    async def verify_audit() -> dict[str, Any]:
        from forge_agent.core.audit import verify_audit_chain

        try:
            return await asyncio.to_thread(verify_audit_chain, store)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc

    @app.get("/api/audit/export")
    async def export_audit_entries(
        format: str = "jsonl",
        event_type: str = "",
        session_id: str = "",
        actor: str = "",
        outcome: str = "",
        since: str = "",
        until: str = "",
        limit: int = 100000,
    ) -> Response:
        from forge_agent.core.audit import AuditError, export_audit

        fmt = (format or "").strip().lower()
        if fmt not in {"jsonl", "csv"}:
            raise HTTPException(status_code=400, detail="Unsupported audit export format")
        lim = max(1, min(int(limit), 100000))
        filters = _audit_filters(
            event_type=event_type,
            session_id=session_id,
            actor=actor,
            outcome=outcome,
            since=since,
            until=until,
        )
        try:
            entries = await asyncio.to_thread(
                lambda: store.list_audit_entries(
                    **filters,
                    ascending=True,
                    limit=lim,
                    offset=0,
                )
            )
            content = await asyncio.to_thread(export_audit, entries or [], fmt)
        except (AuditError, ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc
        media_type = (
            "application/x-ndjson; charset=utf-8"
            if fmt == "jsonl"
            else "text/csv; charset=utf-8"
        )
        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="forge_audit.{fmt}"',
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/mcp/servers")
    async def list_mcp_servers() -> dict[str, Any]:
        return {"servers": mcp_manager.status_summary()}

    @app.post("/api/mcp/servers")
    async def connect_mcp_server(req: ConnectMCPServerRequest) -> dict[str, Any]:
        server_cfg = MCPServerConfig(
            name=req.name.strip(),
            transport=req.transport,
            command=req.command.strip(),
            args=req.args,
            env=req.env,
            cwd=req.cwd,
            url=req.url.strip(),
            headers=req.headers,
            timeout=req.timeout,
            policy=req.policy,
            circuit_breaker_threshold=req.circuit_breaker_threshold,
            circuit_breaker_cooldown_s=req.circuit_breaker_cooldown_s,
        )
        try:
            tools = await mcp_manager.connect_server(server_cfg)
            mcp_manager.save_configs_to_file(user_mcp_path)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(f"MCP connect failed: {exc}")) from exc
        return {
            "server": server_cfg.name,
            "policy": server_cfg.policy,
            "tools": [
                {
                    "name": t.name,
                    "qualified_name": t.qualified_name,
                    "description": t.description,
                    "read_only": t.read_only,
                }
                for t in tools
            ],
        }

    @app.post("/api/mcp/import-json")
    async def import_mcp_json(req: ImportMCPJsonRequest) -> dict[str, Any]:
        try:
            parsed = json.loads(req.config_json)
            result = await mcp_manager.connect_from_dict(parsed)
            mcp_manager.save_configs_to_file(user_mcp_path)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(f"MCP JSON import failed: {exc}")) from exc
        return {**result, "servers": mcp_manager.status_summary()}

    @app.post("/api/mcp/connect-demo")
    async def connect_demo_mcp() -> dict[str, Any]:
        """One-click helper to attach the bundled stdio MCP demo server (`examples/mcp_demo_server.py`)."""
        demo_script = repo_root / "examples" / "mcp_demo_server.py"
        if not demo_script.exists():
            raise HTTPException(status_code=404, detail="Bundled MCP demo server script not found")
        python_cmd = (shutil.which("python3") or shutil.which("python") or "python") if is_frozen() else sys.executable
        server_cfg = MCPServerConfig(
            name="demo-inspector",
            transport="stdio",
            command=python_cmd,
            args=[str(demo_script)],
            cwd=str(repo_root),
        )
        try:
            tools = await mcp_manager.connect_server(server_cfg)
            mcp_manager.save_configs_to_file(user_mcp_path)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(f"Failed to start demo MCP server: {exc}")) from exc
        return {
            "server": "demo-inspector",
            "tools": [
                {
                    "name": t.name,
                    "qualified_name": t.qualified_name,
                    "description": t.description,
                    "read_only": t.read_only,
                }
                for t in tools
            ],
        }

    @app.delete("/api/mcp/servers/{name}")
    async def disconnect_mcp_server(name: str) -> dict[str, Any]:
        ok = await mcp_manager.disconnect_server(name)
        if not ok:
            raise HTTPException(status_code=404, detail=redact_text(f"MCP server '{name}' not connected"))
        mcp_manager.save_configs_to_file(user_mcp_path)
        return {"server": name, "status": "disconnected"}

    @app.patch("/api/mcp/servers/{name}/policy")
    async def update_mcp_server_policy(name: str, req: UpdateMCPServerPolicyRequest) -> dict[str, Any]:
        prev_policy = mcp_manager.server_policies().get(name)
        try:
            pol = mcp_manager.set_server_policy(name, req.policy)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=redact_text(str(exc))) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc
        try:
            mcp_manager.save_configs_to_file(user_mcp_path)
        except OSError as exc:
            if prev_policy is not None:
                try:
                    mcp_manager.set_server_policy(name, prev_policy)
                except (KeyError, ValueError):
                    pass
            _audit_safe(
                event_type="mcp_policy_changed",
                actor="server",
                resource=name,
                outcome="error",
                detail={
                    "server": name,
                    "previous_policy": prev_policy,
                    "new_policy": pol,
                    "error": str(exc),
                },
            )
            raise HTTPException(status_code=500, detail="Failed to persist MCP policy.") from exc
        _audit_safe(
            event_type="mcp_policy_changed",
            actor="server",
            resource=name,
            outcome="ok",
            detail={"server": name, "previous_policy": prev_policy, "new_policy": pol},
        )
        return {"server": name, "policy": pol, "servers": mcp_manager.status_summary()}

    @app.post("/api/mcp/servers/{name}/reset-circuit")
    async def reset_mcp_server_circuit(name: str) -> dict[str, Any]:
        try:
            reset_fn = getattr(mcp_manager, "reset_and_reconnect", None)
            if callable(reset_fn):
                health = await reset_fn(name)
            else:
                health = mcp_manager.reset_circuit(name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=redact_text(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(f"MCP reset/reconnect failed: {exc}")) from exc
        return {"server": name, "health": health, "servers": mcp_manager.status_summary()}

    @app.get("/api/mcp/resources")
    async def list_mcp_resources() -> dict[str, Any]:
        return {"resources": [r.to_dict() for r in mcp_manager.list_resources()]}

    @app.post("/api/mcp/resources/read")
    async def read_mcp_resource(req: ReadMCPResourceRequest) -> dict[str, Any]:
        try:
            content = await mcp_manager.read_resource(req.server, req.uri)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=redact_text(str(exc))) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc
        return {"server": req.server, "uri": req.uri, "content": content}

    @app.get("/api/mcp/prompts")
    async def list_mcp_prompts() -> dict[str, Any]:
        return {"prompts": [p.to_dict() for p in mcp_manager.list_prompts()]}

    @app.post("/api/mcp/prompts/get")
    async def get_mcp_prompt(req: GetMCPPromptRequest) -> dict[str, Any]:
        try:
            text = await mcp_manager.get_prompt(req.server, req.name, req.arguments or None)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=redact_text(str(exc))) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc
        return {"server": req.server, "name": req.name, "prompt": _bound_mcp_prompt(text)}

    @app.get("/api/sessions")
    async def list_sessions(include_archived: bool = False) -> dict[str, Any]:
        return {"sessions": store.list_sessions(include_archived=include_archived)}

    @app.get("/api/sessions/search")
    async def search_sessions_fulltext(q: str = "", limit: int = 20) -> dict[str, Any]:
        hits = store.search_sessions(q, limit=limit)
        return {"query": q, "sessions": hits, "results": hits}

    @app.post("/api/sessions")
    async def create_session(req: CreateSessionRequest) -> dict[str, Any]:
        ws = Path(req.workspace or llm_config.default_workspace)
        if not ws.is_absolute():
            ws = (Path.cwd() / ws).resolve()
        try:
            ws.mkdir(parents=True, exist_ok=True)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=f"Cannot create workspace directory: {exc}") from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid workspace directory: {exc}") from exc
        provider = req.provider or "openai"
        provider_id = (req.provider_id or "").strip() or llm_config.effective_default_provider_id()
        raw_model = (req.model or "").strip()
        if raw_model:
            model = raw_model
        else:
            creds = llm_config.resolve_credentials(provider_id=provider_id, model=None)
            model = str(creds.get("model") or "").strip() or llm_config.effective_default_model()
        sandbox_mode = req.sandbox_mode or cfg.forge_sandbox_mode
        session = store.create_session(
            workspace=str(ws),
            title=req.title or f"{ws.name} ({model or 'new'})",
            sandbox_mode=sandbox_mode,
            provider=provider,
            provider_id=provider_id,
            model=model,
        )
        return {"session": session}

    def _session_model_context(session: dict[str, Any]) -> tuple[str, str]:
        raw_model = str(session.get("model") or "").strip()
        sess_pid = str(session.get("provider_id") or "").strip() or None
        creds = llm_config.resolve_credentials(provider_id=sess_pid, model=raw_model or None)
        sess_model = raw_model or str(creds.get("model") or "").strip() or llm_config.effective_default_model()
        return sess_model, str(creds.get("base_url") or "").strip()

    def _session_compact_threshold(session: dict[str, Any]) -> int:
        sess_model, sess_url = _session_model_context(session)
        return resolve_session_compact_threshold(cfg, sess_model, base_url=sess_url)

    def _session_model_limits_info(
        session: dict[str, Any],
        eff_compact_threshold: int,
    ) -> dict[str, Any] | None:
        sess_model_name, sess_base_url = _session_model_context(session)
        if not sess_model_name:
            return None
        resolved = resolve_model_limits(sess_model_name, base_url=sess_base_url)
        explicit_toks = _effective_explicit_compact_tokens()
        ml = describe_compact_threshold(
            sess_model_name,
            explicit_tokens=explicit_toks if explicit_toks > 0 else 0,
            ratio=cfg.forge_compact_threshold_ratio,
            base_url=sess_base_url,
            limits=resolved,
        )
        if "supports_vision" not in ml:
            ml["supports_vision"] = resolved.supports_vision
        if "supports_reasoning" not in ml:
            ml["supports_reasoning"] = resolved.supports_reasoning
        if "supports_tools" not in ml:
            ml["supports_tools"] = resolved.supports_tools
        return ml

    def _attach_dual_pressure(
        target: dict[str, Any],
        ctx_est: int,
        ml: dict[str, Any] | None,
    ) -> None:
        if not ml:
            return
        ctx_win = int(ml.get("context_window") or 0) or None
        eff_in = int(ml.get("effective_input_limit") or ml.get("context_window") or 0) or None
        max_out = ml.get("max_output_tokens")
        target["model_limits"] = ml
        target["context_window"] = ctx_win
        target["effective_input_limit"] = eff_in
        target["max_output_tokens"] = max_out
        target["limit_source"] = str(ml.get("source") or "")
        target["window_pressure_pct"] = (
            min(100, round((max(0, int(ctx_est)) / max(1, eff_in)) * 100))
            if eff_in
            else 0
        )

    def _inspect_session_context(
        session: dict[str, Any],
        all_msgs: list[dict[str, Any]],
        traces: list[dict[str, Any]],
        eff_compact_threshold: int,
    ) -> dict[str, Any]:
        ws_dir = Path(session["workspace"]).resolve()
        cm = ContextManager(
            tool_output_max_chars=cfg.forge_tool_output_max_chars,
            compact_threshold_tokens=eff_compact_threshold,
        )
        _hydrate_cm_prefix_readonly(cm, store, session["id"], ws_dir)
        if cm.complex_repo is not False:
            skills = _build_skill_registry(str(ws_dir))
            cm.skills_catalog = skills.format_catalog().strip()
        bd = cm.inspect_context_breakdown(
            stored_messages=all_msgs,
            workspace_root=ws_dir,
            sandbox_mode=session["sandbox_mode"],
            active_todos=session.get("todos") or None,
        )
        if any(not m.get("is_compacted") for m in all_msgs):
            latest_main_llm = _latest_main_llm_prompt_tokens(traces)
            bd = _reconcile_breakdown_with_llm(bd, latest_main_llm)
        return bd

    @app.get("/api/sessions/{session_id}")
    async def get_session_detail(session_id: str, light: bool = False) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        all_msgs = store.get_messages(session_id, include_compacted=True)
        active_msgs = [m for m in all_msgs if not m.get("is_compacted")]
        traces = store.get_traces(session_id)
        stats = store.get_session_stats(session_id)
        eff_compact_threshold = _session_compact_threshold(session)
        ml_info = _session_model_limits_info(session, eff_compact_threshold)
        if active_msgs and not light:
            bd = await asyncio.to_thread(
                _inspect_session_context, session, all_msgs, traces, eff_compact_threshold
            )
            stats["context_tokens_est"] = bd["total_tokens_est"]
            stats["compact_threshold_tokens"] = bd["compact_threshold_tokens"]
            stats["context_pressure_pct"] = bd["pressure_pct"]
        elif active_msgs:
            # Fast O(N) CJK-aware estimate respecting Tier-1 pruned watermark + latest post-compaction main LLM trace
            old_prefix, _ = store.prefix_state(session_id)
            ws_key = str(Path(session["workspace"]).resolve())
            old_scope = (
                old_prefix.get("scope")
                if isinstance(old_prefix, dict) and isinstance(old_prefix.get("scope"), list)
                else []
            )
            prefix_valid = isinstance(old_prefix, dict) and (not old_scope or old_scope[0] == ws_key)
            raw_wm = old_prefix.get("pruned_through_seq") if prefix_valid else None
            pruned_wm = raw_wm if isinstance(raw_wm, int) and not isinstance(raw_wm, bool) else None
            turn_att = (
                old_prefix.get("turn_attachments")
                if prefix_valid and isinstance(old_prefix.get("turn_attachments"), dict)
                else {}
            )
            idx_upd = (
                old_prefix.get("updates")
                if prefix_valid and isinstance(old_prefix.get("updates"), dict)
                else {}
            )
            est = ContextManager.estimate_text_tokens(SYSTEM_PROMPT)
            for m in active_msgs:
                raw_c = str(m.get("content") or "")
                seq_val = m.get("seq")
                seq_k = str(seq_val) if seq_val is not None else ""
                if (
                    pruned_wm is not None
                    and seq_val is not None
                    and int(seq_val) <= pruned_wm
                    and m.get("role") == "tool"
                    and len(raw_c) >= 900
                    and not raw_c.startswith("[Pruned stale ")
                ):
                    raw_c = ContextManager._condense_stale_tool_output(m.get("name") or "tool", raw_c)
                est += ContextManager.estimate_text_tokens(raw_c) + 12
                if m.get("role") == "user" and seq_k:
                    if isinstance(idx_upd.get(seq_k), str):
                        est += ContextManager.estimate_text_tokens(idx_upd[seq_k])
                    if isinstance(turn_att.get(seq_k), str):
                        est += ContextManager.estimate_text_tokens(turn_att[seq_k])
                if m.get("tool_calls"):
                    est += ContextManager.estimate_text_tokens(
                        json.dumps(m.get("tool_calls") or [], ensure_ascii=False)
                    )
            latest_llm_prompt = _latest_main_llm_prompt_tokens(traces)
            est = max(est, latest_llm_prompt)
            thresh = max(1, eff_compact_threshold)
            stats["context_tokens_est"] = est
            stats["compact_threshold_tokens"] = thresh
            stats["context_pressure_pct"] = min(100, round((est / thresh) * 100))
        else:
            stats["context_tokens_est"] = 0
            stats["compact_threshold_tokens"] = eff_compact_threshold
            stats["context_pressure_pct"] = 0
        _attach_dual_pressure(stats, int(stats.get("context_tokens_est") or 0), ml_info)
        running_id = _active_run_for_session(session_id)
        progress = store.run_progress(session_id, running_id)
        if progress:
            progress["current_acceptance"] = progress["acceptance"]
            if progress["acceptance"] == "verified":
                revision = progress["revision"]
                if not revision or revision != await workspace_revision(Path(session["workspace"])):
                    progress["current_acceptance"] = "stale"
        recovery = inspect_session_recovery(
            store, session_id, Path(session["workspace"]), active_run_id=running_id
        )
        return {
            "session": session,
            "messages": all_msgs,
            "traces": traces,
            "stats": stats,
            "todos": session.get("todos", []),
            "checkpoints": store.list_checkpoints(session_id, include_content=False),
            "snapshots": store.list_workspace_snapshots(session_id),
            "handoffs": [
                await enrich_handoff_current_acceptance(Path(session["workspace"]), h)
                for h in store.list_worker_handoffs(session_id)
            ],
            "pending_approvals": approvals.list_pending(session_id=session_id),
            "active_run_id": running_id if running_id in channels else None,
            "progress": progress,
            "recovery": recovery,
            "queue": store.queued_prompts(session_id),
            "drafts": store.drafts(session_id),
        }

    @app.patch("/api/sessions/{session_id}")
    async def update_session(session_id: str, req: UpdateSessionRequest) -> dict[str, Any]:
        updated = store.update_session(
            session_id,
            provider=req.provider,
            provider_id=req.provider_id,
            model=req.model,
            sandbox_mode=req.sandbox_mode,
            title=req.title,
            is_pinned=req.is_pinned,
            is_archived=req.is_archived,
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Session not found")
        return {"session": updated}

    async def _cancel_session_active_run(session_id: str, timeout: float = 2.0) -> bool:
        rid = _active_run_for_session(session_id)
        if not rid:
            return True
        task = active_run_tasks.get(rid)
        if task is None or task.done():
            active_session_runs.pop(session_id, None)
            active_run_tasks.pop(rid, None)
            return True
        task.cancel()
        approvals.cancel_for_run(rid)
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
        except (asyncio.CancelledError, Exception):
            pass
        if task.done():
            if active_session_runs.get(session_id) == rid:
                active_session_runs.pop(session_id, None)
            if active_run_tasks.get(rid) is task:
                active_run_tasks.pop(rid, None)
            return True
        return False

    @app.delete("/api/sessions/{session_id}")
    async def delete_session(session_id: str) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法立即删除。"):
            if not await _cancel_session_active_run(session_id):
                raise HTTPException(
                    status_code=409,
                    detail="该会话的活动任务尚未停止，请稍后再删除会话。",
                )
            ok = store.delete_session(session_id)
            if not ok:
                raise HTTPException(status_code=404, detail="Session not found")
            await docker_pool.release(session_id)
        _session_locks.pop(session_id, None)
        return {"session_id": session_id, "status": "deleted"}

    def _resolve_workspace_dir(raw_ws: str) -> Path:
        ws = Path(raw_ws or llm_config.default_workspace)
        if not ws.is_absolute():
            ws = (Path.cwd() / ws).resolve()
        else:
            ws = ws.resolve()
        return ws

    def _list_safe_workspace_files(ws: Path, limit: int = 200) -> list[dict[str, Any]]:
        if not ws.exists() or not ws.is_dir():
            return []
        files: list[dict[str, Any]] = []
        for rel_str, p in iter_workspace_files(ws):
            if _is_secret_path(rel_str, p):
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                sz = 0
            files.append({"path": rel_str, "size": sz})
            if len(files) >= limit:
                break
        return files

    @app.get("/api/commands")
    async def list_slash_commands(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        reg = SlashCommandRegistry(ws)
        cmds = [c.to_dict() for c in reg.list_commands()]
        for mp in mcp_manager.list_prompts():
            cmds.append(
                {
                    "name": mp.slash_name,
                    "cmd": f"/{mp.slash_name}",
                    "description": f"[MCP:{mp.server_name}] {mp.description}",
                    "template": "",
                    "source": "mcp",
                    "path": f"mcp://{mp.server_name}/{mp.name}",
                    "takes_arguments": bool(mp.arguments),
                    "editable": False,
                }
            )
        return {
            "workspace": str(ws),
            "commands_dir": str(reg.commands_dir),
            "commands": cmds,
        }

    @app.get("/api/modes")
    async def list_agent_modes(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        reg = ModeRegistry(ws)
        return {
            "workspace": str(ws),
            "modes_path": str(reg.modes_path),
            "modes": [m.to_dict() for m in reg.list_modes()],
        }

    @app.post("/api/modes")
    async def save_agent_mode(req: SaveModeRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        reg = ModeRegistry(ws)
        try:
            saved = reg.save_custom_mode(
                mode_id=req.id,
                label=req.label,
                description=req.description,
                system_prompt=req.system_prompt,
                read_only=req.read_only,
                denied_tools=req.denied_tools,
                allowed_tools=req.allowed_tools,
                default_permission_mode=req.default_permission_mode,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"mode": saved.to_dict()}

    @app.delete("/api/modes/{mode_id}")
    async def delete_agent_mode(
        mode_id: str, workspace: str = ""
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        ok = ModeRegistry(ws).delete_custom_mode(mode_id)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Custom mode '{mode_id}' not found.")
        return {"id": mode_id, "status": "deleted"}

    @app.get("/api/workspace/rules")
    async def list_workspace_rules(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        reg = ScopedRuleRegistry(ws)
        return {
            "workspace": str(ws),
            "rules_dir": str(reg.rules_dir),
            "rules": [r.to_dict() for r in reg.list_rules()],
        }

    @app.get("/api/workspace/rules/provenance")
    async def get_workspace_rules_provenance(
        workspace: str = "",
        session_id: str = "",
        prompt: str = "",
        files: str = "",
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        file_list = [p.strip() for p in files.split(",") if p.strip()]
        resolution = await asyncio.to_thread(
            resolve_effective_rules,
            ws,
            prompt=prompt,
            file_paths=file_list,
        )
        report = resolution.to_report()
        pending_diff: dict[str, Any] = {
            "has_previous": False,
            "changed": False,
            "prefix_changed": False,
            "tail_changed": False,
            "changes": [],
            "summary": "",
        }
        last_cache_explanation = ""
        last_rule_diff: dict[str, Any] | None = None
        if session_id.strip():
            _, last_req = store.prefix_state(session_id.strip())
            if isinstance(last_req, dict):
                pending_diff = diff_rule_snapshots(last_req.get("rules_snapshot"), report["snapshot"])
                last_cache_explanation = str(last_req.get("last_cache_explanation") or "")
                if isinstance(last_req.get("last_rule_diff"), dict):
                    last_rule_diff = last_req["last_rule_diff"]
        return {
            "workspace": str(ws),
            "entries": report["entries"],
            "summary": report["summary"],
            "prefix_rule_digest": report["prefix_rule_digest"],
            "tail_rule_digest": report["tail_rule_digest"],
            "pending_diff": pending_diff,
            "last_cache_explanation": last_cache_explanation,
            "last_rule_diff": last_rule_diff,
        }

    @app.post("/api/workspace/rules")
    async def save_workspace_rule(req: SaveRuleRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        reg = ScopedRuleRegistry(ws)
        try:
            saved = reg.save_rule(
                name=req.name,
                description=req.description,
                body=req.body,
                globs=req.globs,
                keywords=req.keywords,
                always_apply=req.always_apply,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"rule": saved.to_dict()}

    @app.delete("/api/workspace/rules/{name}")
    async def delete_workspace_rule(
        name: str, workspace: str = ""
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        ok = ScopedRuleRegistry(ws).delete_rule(name)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Rule '{name}' not found.")
        return {"name": name, "status": "deleted"}

    @app.get("/api/workspace/diagnostics")
    async def get_workspace_diagnostics(
        workspace: str = "",
        path: str = "",
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        report = await run_diagnostics(
            ws,
            rel_path=path.strip() or None,
            timeout=10.0,
            lsp_manager=get_lsp_manager(),
            deny_data_dirs=(cfg.resolved_db_path().parent,),
        )
        return {
            "workspace": str(ws),
            "available_providers": sorted(detect_available_providers().keys()),
            "report": report.to_dict(),
        }

    @app.get("/api/lsp/servers")
    async def get_lsp_servers(workspace: str = "") -> dict[str, Any]:
        mgr = get_lsp_manager()
        servers = mgr.detect_servers()
        ws_label = ""
        if (workspace or "").strip():
            ws_label = str(_resolve_workspace_dir(workspace))
        return {
            "workspace": ws_label,
            "servers": servers,
            "active_servers": sum(1 for s in servers if s.get("active")),
            "running_servers": sum(int(s.get("running_servers", 0) or 0) for s in servers),
            "max_active_servers": mgr.max_active_servers,
            "idle_ttl_s": mgr.idle_ttl_s,
        }

    @app.get("/api/workspace/lsp/hover")
    async def get_workspace_lsp_hover(
        workspace: str = "",
        path: str = "",
        line: int = 1,
        column: int = 1,
    ) -> dict[str, Any]:
        from forge_agent.lsp.client import LSPError
        from forge_agent.lsp.manager import LSPUnavailableError

        ws = _resolve_workspace_dir(workspace)
        data_dir_tuple = (cfg.resolved_db_path().parent,)
        rel = (path or "").strip()
        if not rel:
            raise HTTPException(status_code=400, detail="Query parameter 'path' is required.")
        try:
            target = resolve_safe_path(ws, rel)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        if not target.is_relative_to(ws):
            raise HTTPException(status_code=403, detail=f"Path '{rel}' escapes workspace root.")
        if matches_denied_secret_path(
            rel, resolved_path=target, extra_deny_dirs=data_dir_tuple, workspace_root=ws
        ):
            raise HTTPException(status_code=403, detail=f"Blocked access to sensitive secret path '{rel}'.")
        if not target.is_file():
            raise HTTPException(status_code=404, detail=f"File '{rel}' not found.")
        if line < 1 or column < 1:
            raise HTTPException(status_code=400, detail="'line' and 'column' must be 1-based positive integers.")
        rel_norm = target.relative_to(ws).as_posix()
        try:
            hover = await get_lsp_manager().get_hover(
                ws, rel_norm, line, column, deny_data_dirs=data_dir_tuple
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=redact_text(str(exc))) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc))) from exc
        except (LSPUnavailableError, LSPError, asyncio.TimeoutError) as exc:
            return {
                "workspace": str(ws),
                "path": rel_norm,
                "line": line,
                "column": column,
                "backend": "ast_fallback",
                "available": False,
                "reason": redact_text(str(exc)),
                "hover": None,
            }
        return {
            "workspace": str(ws),
            "path": rel_norm,
            "line": line,
            "column": column,
            "backend": "lsp",
            "available": True,
            "hover": hover,
        }

    @app.post("/api/lsp/restart")
    async def restart_lsp(payload: dict[str, Any] | None = Body(default=None)) -> dict[str, Any]:
        body = payload or {}
        ws_raw = str(body.get("workspace") or "").strip()
        language = str(body.get("language") or "").strip().lower()
        ws = _resolve_workspace_dir(ws_raw) if ws_raw else None
        mgr = get_lsp_manager()
        restarted = await mgr.restart(workspace=ws, language=language or None)
        servers = mgr.detect_servers()
        return {
            "restarted": restarted,
            "servers": servers,
            "active_servers": sum(1 for s in servers if s.get("active")),
        }

    @app.get("/api/workspace/symbols/impact")
    async def get_workspace_symbol_impact(
        workspace: str = "",
        symbol: str = "",
        depth: int = 2,
        path: str = "",
    ) -> dict[str, Any]:
        from forge_agent.core.symbols import trace_symbol_impact

        clean_symbol = (symbol or "").strip()
        if not clean_symbol:
            raise HTTPException(status_code=400, detail="Query parameter 'symbol' is required.")
        if len(clean_symbol) > 120:
            raise HTTPException(status_code=400, detail="Symbol name is too long (max 120 chars).")
        ws = _resolve_workspace_dir(workspace)
        safe_depth = max(1, min(4, int(depth or 2)))
        try:
            impact = await asyncio.to_thread(
                trace_symbol_impact,
                ws,
                clean_symbol,
                depth=safe_depth,
                max_nodes=80,
                subpath=path.strip() or ".",
                deny_data_dirs=(cfg.resolved_db_path().parent,),
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"workspace": str(ws), **impact}

    @app.get("/api/observability/overview")
    async def get_observability_overview_api(
        days: int = 30,
        workspace: str = "",
    ) -> dict[str, Any]:
        safe_days = max(1, min(365, int(days or 30)))
        ws_value: str | None = None
        if (workspace or "").strip():
            try:
                ws_value = str(_resolve_workspace_dir(workspace.strip()))
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            return await asyncio.to_thread(
                store.get_observability_overview,
                days=safe_days,
                workspace=ws_value,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/api/recipes")
    async def list_workspace_recipes(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        reg = RecipeRegistry(ws)
        return {
            "workspace": str(ws),
            "recipes_dir": str(reg.recipes_dir),
            "recipes": [r.to_dict() for r in reg.list_recipes()],
        }

    @app.post("/api/recipes/run")
    async def run_workspace_recipe(
        req: RunRecipeRequest,
        x_tenant_id: str = Header(default="default", alias="X-Tenant-Id"),
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        try:
            spec = RecipeRegistry(ws).get(req.recipe, allow_arbitrary_path=False)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid recipe: {exc}") from exc
        if spec is None:
            raise HTTPException(status_code=404, detail=f"Recipe '{req.recipe}' not found.")
        try:
            recipe_role_clients, owned_recipe_clients = llm_config.build_role_clients(
                provider="openai",
                provider_id=req.provider_id,
                fallback_model=req.model,
            )
            llm = recipe_role_clients["main"]
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        # Deduct RPM/TPM only after recipe & provider validation succeeds so 400/404 never drains quotas
        allowed, retry_after, reason = rate_limiter.check_and_consume_request(tenant_id=x_tenant_id)
        if not allowed:
            await close_llm_clients(owned_recipe_clients)
            raise HTTPException(
                status_code=429,
                detail=reason,
                headers={"Retry-After": str(max(1, int(retry_after)))},
            )

        recipe_task_id = f"recipe_{uuid.uuid4().hex[:10]}"
        task: asyncio.Task[Any] | None = None
        tokens_recorded = False
        try:
            sandbox_mode = req.sandbox_mode or cfg.forge_sandbox_mode
            sb = create_sandbox(
                mode=sandbox_mode,
                workspace_root=str(ws),
                docker_image=cfg.forge_docker_image,
            )
            task = asyncio.create_task(
                run_recipe(
                    spec,
                    params=req.params,
                    cfg=cfg,
                    llm=llm,
                    explorer_llm=recipe_role_clients.get("explorer"),
                    reviewer_llm=recipe_role_clients.get("reviewer"),
                    worker_llm=recipe_role_clients.get("worker"),
                    compactor_llm=recipe_role_clients.get("compactor"),
                    sandbox=sb,
                    store=store,
                    auto_approve=req.auto_approve,
                )
            )
            active_run_tasks[recipe_task_id] = task
            result = await task
            rate_limiter.record_token_usage(x_tenant_id, result.total_tokens)
            tokens_recorded = True
            return {"result": result.to_dict()}
        except asyncio.CancelledError:
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            raise
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            if not tokens_recorded:
                rate_limiter.record_token_usage(x_tenant_id, 0)
            active_run_tasks.pop(recipe_task_id, None)
            await close_llm_clients(owned_recipe_clients)

    @app.post("/api/commands")
    async def save_slash_command(req: SaveSlashCommandRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        reg = SlashCommandRegistry(ws)
        try:
            saved = reg.save_command(req.name, req.description, req.template)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"command": saved.to_dict()}

    @app.delete("/api/commands/{name}")
    async def delete_slash_command(
        name: str, workspace: str = ""
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        reg = SlashCommandRegistry(ws)
        ok = reg.delete_command(name)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Custom command '{name}' not found.")
        return {"name": name, "status": "deleted"}

    @app.get("/api/usage/summary")
    async def get_usage_summary() -> dict[str, Any]:
        return store.get_global_usage_summary()

    @app.delete("/api/usage/summary")
    async def clear_usage_summary() -> dict[str, Any]:
        quota = float(getattr(cfg, "forge_tenant_daily_cost_usd", 0.0) or 0.0)
        hide_usage = getattr(store, "hide_usage_history", None)
        if not callable(hide_usage):
            raise HTTPException(
                status_code=503,
                detail="Usage history soft-hide support is not available in this build.",
            )
        result = await asyncio.to_thread(
            hide_usage,
            tenant_daily_cost_usd=quota,
            actor="server",
        )
        if isinstance(result, dict) and result.get("blocked"):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Cannot clear usage counters while a daily tenant cost quota is enabled "
                    f"({result.get('reason') or 'quota_protection_enabled'})."
                ),
            )
        if isinstance(result, dict):
            return result
        return {"cleared": result}

    @app.get("/api/workspace/files")
    async def list_workspace_files_direct(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        files = await asyncio.to_thread(_list_safe_workspace_files, ws)
        return {"workspace": str(ws), "files": files}

    @app.get("/api/workspace/file")
    async def read_workspace_file_direct(
        workspace: str = "", path: str = ""
    ) -> dict[str, Any]:
        if not path.strip():
            raise HTTPException(status_code=400, detail="File path is required.")
        ws = _resolve_workspace_dir(workspace)
        try:
            target = resolve_safe_path(ws, path)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if _is_secret_path(path, target):
            raise HTTPException(status_code=403, detail="Access to sensitive secret file is blocked.")
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail=f"File '{path}' not found.")

        def _read_preview() -> tuple[str, int, bool]:
            size = target.stat().st_size
            with target.open("rb") as fh:
                chunk = fh.read(_PREVIEW_MAX_BYTES + 1)
            raw_text = chunk[:_PREVIEW_MAX_BYTES].decode("utf-8", errors="replace")
            is_trunc = size > _PREVIEW_MAX_BYTES or len(raw_text) > 80_000
            return raw_text[:80_000], len(raw_text.splitlines()), is_trunc

        try:
            content, line_count, is_truncated = await asyncio.to_thread(_read_preview)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to read file: {exc}") from exc
        return {
            "path": target.relative_to(ws).as_posix(),
            "content": content,
            "lines": line_count,
            "truncated": is_truncated,
        }

    @app.get("/api/workspace/memory")
    async def get_workspace_memory(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        for fname in ("FORGE.md", "AGENTS.md"):
            cand = ws / fname
            if not cand.exists() and not cand.is_symlink():
                continue
            try:
                target = resolve_safe_path(ws, fname)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            if _is_secret_path(fname, target):
                raise HTTPException(status_code=403, detail="Access to sensitive secret file is blocked.")
            if target.is_file():
                def _read_mem(p: Path = target) -> str:
                    with p.open("rb") as fh:
                        chunk = fh.read(_PREVIEW_MAX_BYTES + 1)
                    return chunk[:_PREVIEW_MAX_BYTES].decode("utf-8", errors="replace")

                try:
                    content = await asyncio.to_thread(_read_mem)
                except PermissionError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
                except OSError as exc:
                    raise HTTPException(status_code=400, detail=f"Failed to read memory file: {exc}") from exc
                return {
                    "workspace": str(ws),
                    "filename": fname,
                    "exists": True,
                    "content": content,
                }
        return {"workspace": str(ws), "filename": "FORGE.md", "exists": False, "content": ""}

    @app.put("/api/workspace/memory")
    async def save_workspace_memory(req: SaveWorkspaceMemoryRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        try:
            ws.mkdir(parents=True, exist_ok=True)
            target = resolve_safe_path(ws, "FORGE.md")
            content = req.content.strip()
            if not content:
                if target.exists():
                    target.unlink()
                return {"workspace": str(ws), "filename": "FORGE.md", "exists": False, "chars": 0}
            target.write_text(req.content, encoding="utf-8")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to save memory file: {exc}") from exc
        return {
            "workspace": str(ws),
            "filename": "FORGE.md",
            "exists": True,
            "chars": len(req.content),
        }

    @app.get("/api/workspace/memories")
    async def list_episodic_memories_api(
        workspace: str = "",
        q: str = "",
        category: str = "",
        limit: int = 30,
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        safe_limit = max(1, min(200, int(limit or 30)))
        if q.strip():
            items = await asyncio.to_thread(
                store.search_episodic_memories,
                ws,
                q.strip(),
                limit=safe_limit,
                category=category,
            )
        else:
            fetch_limit = min(500, safe_limit * 5) if category.strip() else safe_limit
            items = await asyncio.to_thread(store.list_episodic_memories, ws, limit=fetch_limit)
            if category.strip():
                items = [m for m in items if m.get("category") == category.strip().lower()][:safe_limit]
        return {"workspace": str(ws), "memories": items, "count": len(items)}

    @app.post("/api/workspace/memories")
    async def save_episodic_memory_api(req: UpsertEpisodicMemoryRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        if req.id.strip() and store.get_episodic_memory(req.id.strip()) is None:
            raise HTTPException(status_code=404, detail="Episodic memory not found")
        try:
            saved = await asyncio.to_thread(
                store.upsert_episodic_memory,
                workspace=ws,
                memory_id=req.id.strip() or None,
                source_session_id=req.source_session_id.strip(),
                title=req.title,
                category=req.category,
                problem_pattern=req.problem_pattern,
                root_cause=req.root_cause,
                solution=req.solution,
                related_paths=req.related_paths,
                tags=req.tags,
                confidence=req.confidence,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"memory": saved}

    @app.delete("/api/workspace/memories/{memory_id}")
    async def delete_episodic_memory_api(memory_id: str) -> dict[str, Any]:
        ok = await asyncio.to_thread(store.delete_episodic_memory, memory_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Episodic memory not found")
        return {"id": memory_id, "status": "deleted"}

    @app.post("/api/sessions/{session_id}/extract-memories")
    async def extract_session_episodic_memories(
        session_id: str,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        from forge_agent.core.episodic_memory import EpisodicMemoryExtractor

        async with _session_exclusive(session_id, "该会话正在执行其他操作，请等待完成后再提炼经验。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            try:
                extract_llm = llm_config.build_client(
                    provider=session["provider"],
                    provider_id=session.get("provider_id") or None,
                    model=session["model"] or None,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            allowed, retry_after, reason = rate_limiter.check_and_consume_request(
                tenant_id=x_tenant_id, estimated_tokens=4000
            )
            if not allowed:
                closer = getattr(extract_llm, "aclose", None)
                if callable(closer):
                    await closer()
                raise HTTPException(
                    status_code=429,
                    detail=reason or "Rate limit exceeded",
                    headers={"Retry-After": str(int(retry_after or 1))},
                )
            tokens_recorded = False
            try:
                before_max_trace_id = max(
                    (int(t.get("id") or 0) for t in store.get_traces(session_id)),
                    default=0,
                )
                extractor = EpisodicMemoryExtractor(extract_llm)
                saved = await extractor.extract_from_session(
                    store,
                    session_id,
                    Path(session["workspace"]),
                )
                extracted_tokens = int(getattr(extractor, "last_total_tokens", 0) or 0)
                if extracted_tokens <= 0:
                    extracted_tokens = sum(
                        int(t.get("prompt_tokens") or 0) + int(t.get("completion_tokens") or 0)
                        for t in store.get_traces(session_id)
                        if int(t.get("id") or 0) > before_max_trace_id
                        and t.get("kind") == "llm"
                        and (t.get("metadata") or {}).get("purpose") == "episodic_memory_extract"
                    )
                rate_limiter.record_token_usage(x_tenant_id, extracted_tokens)
                tokens_recorded = True
                return {"memories": saved, "extracted": len(saved)}
            finally:
                if not tokens_recorded:
                    rate_limiter.record_token_usage(x_tenant_id, 0)
                closer = getattr(extract_llm, "aclose", None)
                if callable(closer):
                    await closer()

    @app.get("/api/workspace/search")
    async def search_workspace_code(
        workspace: str = "",
        q: str = "",
        limit: int = 40,
    ) -> dict[str, Any]:
        query = q.strip()[:200]
        if not query:
            return {"workspace": str(_resolve_workspace_dir(workspace)), "query": "", "matches": []}
        ws = _resolve_workspace_dir(workspace)
        max_hits = max(1, min(100, int(limit)))
        # Guard against ReDoS nested quantifiers on untrusted search strings
        has_nested_quant = bool(re.search(r"\([^)]*[+*][^)]*\)[+*?{]", query))
        if len(query) > 80 or has_nested_quant:
            rx = re.compile(re.escape(query), re.IGNORECASE)
        else:
            try:
                rx = re.compile(query, re.IGNORECASE)
            except re.error:
                rx = re.compile(re.escape(query), re.IGNORECASE)

        def _scan() -> list[dict[str, Any]]:
            found: list[dict[str, Any]] = []
            for item in _list_safe_workspace_files(ws, limit=300):
                fpath = ws / item["path"]
                if item["size"] > 500_000 or _is_secret_path(item["path"], fpath):
                    continue
                try:
                    with fpath.open("rb") as fh:
                        if b"\x00" in fh.read(4096):
                            continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if rx.search(line):
                        found.append({"path": item["path"], "line": lineno, "text": line.strip()[:180]})
                        if len(found) >= max_hits:
                            return found
            return found

        matches = await asyncio.to_thread(_scan)
        return {"workspace": str(ws), "query": query, "matches": matches}

    @app.post("/api/workspace/index/rebuild")
    async def rebuild_workspace_index(
        payload: dict[str, Any] | None = Body(default=None),
        workspace: str = "",
    ) -> dict[str, Any]:
        body = payload or {}
        ws_raw = str(body.get("workspace") or workspace or "").strip()
        ws = _resolve_workspace_dir(ws_raw)
        if not ws.is_dir():
            raise HTTPException(status_code=400, detail=f"Workspace '{ws}' does not exist.")
        try:
            max_files = int(body.get("max_files", 2000))
            max_file_bytes = int(body.get("max_file_bytes", 256_000))
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="'max_files' and 'max_file_bytes' must be integers.") from exc
        max_files = max(1, min(10_000, max_files))
        max_file_bytes = max(1024, min(2_000_000, max_file_bytes))
        idx = WorkspaceCodeIndex(ws, deny_data_dirs=(cfg.resolved_db_path().parent,))
        try:
            stats = await asyncio.to_thread(
                idx.sync_incremental, max_files=max_files, max_file_bytes=max_file_bytes
            )
            status = await asyncio.to_thread(idx.status)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Index rebuild failed: {redact_text(f'{type(exc).__name__}: {exc}')[:300]}",
            ) from exc
        return {
            "workspace": str(ws),
            "index_db": str(idx.index_db_path),
            "stats": stats.to_dict(),
            "status": status,
        }

    @app.get("/api/workspace/index/status")
    async def get_workspace_index_status(workspace: str = "") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        idx = WorkspaceCodeIndex(ws, deny_data_dirs=(cfg.resolved_db_path().parent,))
        status = await asyncio.to_thread(idx.status)
        return {"workspace": str(ws), "db_path": str(idx.index_db_path), **status}

    @app.get("/api/workspace/search/semantic")
    async def search_workspace_semantic(
        workspace: str = "",
        q: str = "",
        top_k: int = 8,
        path: str = "",
        refresh: bool = True,
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        query = (q or "").strip()
        if not query:
            raise HTTPException(status_code=400, detail="Query parameter 'q' is required.")
        query = query[:1000]
        safe_k = max(1, min(20, int(top_k or 8)))
        prefix = ""
        raw_prefix = (path or "").strip()
        if raw_prefix and raw_prefix != ".":
            try:
                target = resolve_safe_path(ws, raw_prefix)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
            if not target.is_relative_to(ws):
                raise HTTPException(status_code=403, detail=f"Path '{raw_prefix}' escapes workspace root.")
            if matches_denied_secret_path(
                raw_prefix,
                resolved_path=target,
                extra_deny_dirs=(cfg.resolved_db_path().parent,),
                workspace_root=ws,
            ):
                raise HTTPException(
                    status_code=403,
                    detail=f"Blocked access to sensitive secret path '{raw_prefix}'.",
                )
            if not target.exists():
                raise HTTPException(status_code=404, detail=f"Path '{raw_prefix}' not found.")
            rel_prefix = target.relative_to(ws).as_posix()
            prefix = rel_prefix + ("/" if target.is_dir() else "")
        idx = WorkspaceCodeIndex(ws, deny_data_dirs=(cfg.resolved_db_path().parent,))

        def _run() -> tuple[Any, list[Any]]:
            sync = idx.sync_incremental() if refresh else None
            hits = idx.search(query, top_k=safe_k, path_prefix=prefix)
            return sync, hits

        try:
            sync, hits = await asyncio.to_thread(_run)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Semantic search failed: {redact_text(f'{type(exc).__name__}: {exc}')[:300]}",
            ) from exc
        return {
            "workspace": str(ws),
            "query": query,
            "top_k": safe_k,
            "path_prefix": prefix,
            "hit_count": len(hits),
            "hits": [h.to_dict() for h in hits],
            "sync": sync.to_dict() if sync is not None else None,
            "index_db": str(idx.index_db_path),
        }

    @app.get("/api/workspace/diff")
    async def get_workspace_diff(
        workspace: str = "",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        root = await resolve_git_root(ws)
        if root:
            try:
                return await git_review.review(ws, root, _run_git_cmd, _is_secret_path)
            except (ValueError, OSError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc

        # 2. Fallback for non-Git workspaces: compute live unified diffs from active SQLite file checkpoints!
        files_out: list[dict[str, Any]] = []
        if session_id:
            cps = store.list_checkpoints(session_id=session_id, include_content=True)
            # Undo entries are recovery actions, never a new baseline for the review panel.
            oldest_by_path: dict[str, dict[str, Any]] = {}
            latest_cp_id: dict[str, str] = {}
            for cp in cps:
                p = str(cp["rel_path"])
                if not cp["rolled_back"] and p not in latest_cp_id:
                    latest_cp_id[p] = str(cp["id"])
                if cp["tool_name"] != "undo_rollback":
                    oldest_by_path[p] = cp
            for rel_p, cp in oldest_by_path.items():
                if rel_p not in latest_cp_id:
                    continue
                try:
                    target = resolve_safe_path(ws, rel_p)
                except PermissionError:
                    continue
                before_text = (cp.get("before_content") or "") if cp["existed"] else ""
                after_text = (
                    target.read_text(encoding="utf-8", errors="replace")
                    if target.exists() and target.is_file()
                    else ""
                )
                if before_text == after_text and cp["existed"] == target.exists():
                    continue
                diff_text = "".join(
                    difflib.unified_diff(
                        before_text.splitlines(keepends=True),
                        after_text.splitlines(keepends=True),
                        fromfile=f"a/{rel_p}",
                        tofile=f"b/{rel_p}",
                        n=2,
                    )
                )
                add_n = sum(1 for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
                del_n = sum(1 for ln in diff_text.splitlines() if ln.startswith("-") and not ln.startswith("---"))
                files_out.append(
                    {
                        "path": rel_p,
                        "status": "A" if not cp["existed"] else "M",
                        "diff": diff_text,
                        "added": add_n,
                        "removed": del_n,
                        "checkpoint_id": latest_cp_id.get(rel_p),
                        "hunks": [h.to_dict() for h in parse_diff_hunks(diff_text)],
                    }
                )
        return {"workspace": str(ws), "source": "checkpoints", "is_git_repo": False, "files": files_out}

    @app.post("/api/workspace/diff/revert-hunk")
    async def revert_workspace_diff_hunk(req: RevertHunkRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        try:
            target = resolve_safe_path(ws, req.path)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        if _is_secret_path(req.path, target):
            raise HTTPException(status_code=403, detail="Access to sensitive secret file is blocked.")
        if not target.is_file():
            raise HTTPException(status_code=404, detail=f"File '{req.path}' not found.")
        hunks = parse_diff_hunks(req.diff)
        if req.hunk_index < 0 or req.hunk_index >= len(hunks):
            raise HTTPException(status_code=400, detail=f"Invalid hunk_index {req.hunk_index} (found {len(hunks)} hunks).")
        try:
            with target.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                current = fh.read()
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to read file: {exc}") from exc
        try:
            reverted = revert_single_hunk(current, hunks[req.hunk_index])
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        try:
            with target.open("w", encoding="utf-8", newline="") as fh:
                fh.write(reverted)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=redact_text(str(exc))) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to write file: {exc}") from exc
        return {"path": req.path, "hunk_index": req.hunk_index, "status": "reverted"}

    @app.post("/api/workspace/git/commit")
    async def commit_workspace_git(req: WorkspaceGitCommitRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        if not ws.exists():
            raise HTTPException(status_code=404, detail="Workspace not found.")
        root = await resolve_git_root(ws)
        if not root:
            raise HTTPException(status_code=400, detail="当前工作区不在 Git 仓库内")
        try:
            output = await git_review.commit(ws, root, req, _run_git_cmd, _is_secret_path)
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"status": "committed", "output": output}

    @app.post("/api/workspace/git/discard")
    async def discard_workspace_git_file(req: WorkspaceGitDiscardRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        raw_p = (req.path or "").strip()
        if not raw_p or raw_p in {".", "./", ".\\"} or any(ord(ch) < 32 for ch in raw_p):
            raise HTTPException(status_code=400, detail="必须指定具体文件路径，禁止批量丢弃整个工作区改动。")
        if raw_p.startswith(":(") or raw_p.startswith(":"):
            raise HTTPException(status_code=400, detail="禁止在 git discard 中使用路径魔法语法（pathspec magic）。")
        try:
            target = resolve_safe_path(ws, raw_p)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        rel = target.relative_to(ws.resolve()).as_posix()
        if not rel or rel == "." or rel.startswith(":(") or target.is_dir():
            raise HTTPException(status_code=400, detail="仅支持丢弃单个文件的改动，不允许指定目录。")
        # Reject symlinks (leaf or intermediate) and sensitive secret paths
        probe = ws.resolve()
        for part in Path(rel).parts:
            probe = probe / part
            if probe.is_symlink():
                raise HTTPException(status_code=403, detail="禁止对符号链接执行 git discard。")
        if _is_secret_path(raw_p, target):
            raise HTTPException(status_code=403, detail="禁止对敏感凭据文件执行 git discard。")
        rc, _, err = await _run_git_cmd(ws, "--literal-pathspecs", "checkout", "--", rel, timeout=8.0)
        if rc != 0:
            raise HTTPException(status_code=400, detail=err.strip() or "git checkout failed")
        return {"status": "discarded", "path": rel}

    @app.get("/api/workspace/worktrees")
    async def get_workspace_worktrees(workspace: str = ".") -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        repo_root, wts = await list_worktrees(ws)
        return {
            "is_git_repo": repo_root is not None,
            "repo_root": str(repo_root) if repo_root else None,
            "worktrees": [w.to_dict() for w in wts],
        }

    @app.post("/api/workspace/worktrees")
    async def create_workspace_worktree(req: CreateWorktreeRequest) -> dict[str, Any]:
        ws = _resolve_workspace_dir(req.workspace)
        try:
            wt = await create_worktree(ws, req.name)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"worktree": wt.to_dict()}

    @app.delete("/api/workspace/worktrees")
    async def delete_workspace_worktree(workspace: str = ".", path: str = "") -> dict[str, Any]:
        if not path.strip():
            raise HTTPException(status_code=400, detail="Query param 'path' is required.")
        ws = _resolve_workspace_dir(workspace)
        try:
            target = Path(path).resolve()
            for sid in list(active_session_runs):
                if not _active_run_for_session(sid):
                    continue
                session = store.get_session(sid)
                if session and Path(session["workspace"]).resolve().is_relative_to(target):
                    raise ValueError("该工作树仍有任务在运行")
            res = await remove_worktree(ws, path)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return res

    @app.get("/api/sessions/{session_id}/context-breakdown")
    async def get_session_context_breakdown(session_id: str) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        all_msgs = store.get_messages(session_id, include_compacted=True)
        traces = store.get_traces(session_id)
        eff_compact_threshold = _session_compact_threshold(session)
        bd = await asyncio.to_thread(
            _inspect_session_context, session, all_msgs, traces, eff_compact_threshold
        )
        ml_info = _session_model_limits_info(session, eff_compact_threshold)
        _attach_dual_pressure(bd, int(bd.get("total_tokens_est") or 0), ml_info)
        return bd

    @app.post("/api/sessions/{session_id}/compact")
    async def compact_session_now(
        session_id: str,
        req: CompactSessionRequest | None = None,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        async with _session_exclusive(session_id, "该会话正在执行其他操作，请等待完成后再手动压缩上下文。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            if _active_run_for_session(session_id):
                raise HTTPException(
                    status_code=409,
                    detail="该会话有任务正在运行，请等待完成或取消后再手动压缩上下文。",
                )
            ws = Path(session["workspace"]).resolve()
            old_prefix, _ = store.prefix_state(session_id)
            old_scope = old_prefix.get("scope") if isinstance(old_prefix.get("scope"), list) else []
            include_skills = not (
                bool(old_scope and old_scope[0] == str(ws))
                and old_prefix.get("complex_repo") is False
            )
            skills = _build_skill_registry(str(ws)) if include_skills else None
            cm = ContextManager(
                tool_output_max_chars=cfg.forge_tool_output_max_chars,
                compact_threshold_tokens=_session_compact_threshold(session),
                skills_catalog=skills.format_catalog() if skills is not None else "",
            )
            await asyncio.to_thread(cm.bind_session, store, session_id, ws, session["sandbox_mode"])
            focus = (req.focus if req else "").strip()
            use_llm = True if req is None else req.use_llm
            condense_llm = None
            quota_consumed = False
            if use_llm and llm_config.has_available_llm():
                try:
                    condense_llm = llm_config.build_role_client(
                        "compactor",
                        provider=session["provider"],
                        provider_id=session.get("provider_id") or None,
                        fallback_model=session["model"] or None,
                    )
                except Exception:
                    condense_llm = None
            if condense_llm is not None:
                allowed, retry_after, reason = rate_limiter.check_and_consume_request(
                    tenant_id=x_tenant_id, estimated_tokens=2000
                )
                if not allowed:
                    closer = getattr(condense_llm, "aclose", None)
                    if callable(closer):
                        await closer()
                    raise HTTPException(
                        status_code=429,
                        detail=reason,
                        headers={"Retry-After": str(max(1, int(retry_after)))},
                    )
                quota_consumed = True
            tokens_recorded = False
            try:
                try:
                    info = await cm.maybe_compact_async(
                        store=store,
                        session_id=session_id,
                        workspace_root=ws,
                        sandbox_mode=session["sandbox_mode"],
                        force=True,
                        llm=condense_llm,
                        focus=focus,
                    )
                except ValueError as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
                if info is None:
                    return {"compacted": False, "reason": "消息数过少，当前无需压缩。"}
                manual_run_id = f"manual_{uuid.uuid4().hex[:8]}"
                if usage := info.get("usage"):
                    store.add_trace(
                        session_id=session_id,
                        run_id=manual_run_id,
                        step=0,
                        kind="llm",
                        name=usage["model"],
                        status="ok",
                        latency_ms=usage["latency_ms"],
                        prompt_tokens=usage["prompt_tokens"],
                        completion_tokens=usage["completion_tokens"],
                        metadata={**usage, "purpose": "compaction"},
                    )
                    if quota_consumed:
                        rate_limiter.record_token_usage(
                            x_tenant_id,
                            int(usage.get("prompt_tokens") or 0) + int(usage.get("completion_tokens") or 0),
                        )
                        tokens_recorded = True
                store.add_trace(
                    session_id=session_id,
                    run_id=manual_run_id,
                    step=0,
                    kind="compaction",
                    name="manual_context_compaction",
                    status="ok",
                    metadata=info,
                )
                return {"compacted": True, **info}
            finally:
                if quota_consumed and not tokens_recorded:
                    rate_limiter.record_token_usage(x_tenant_id, 0)
                    tokens_recorded = True
                closer = getattr(condense_llm, "aclose", None)
                if callable(closer):
                    await closer()

    @app.get("/api/sessions/{session_id}/export")
    async def export_session(
        session_id: str,
        format: Literal["markdown", "html"] = "markdown",
    ) -> Any:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        msgs = store.get_messages(session_id, include_compacted=True)
        stats = store.get_session_stats(session_id)
        if format == "html":
            traces = store.get_traces(session_id)
            checkpoints = store.list_checkpoints(session_id)
            html_doc = render_session_replay_html(session, msgs, traces, stats, checkpoints)
            return HTMLResponse(
                content=html_doc,
                headers={"Content-Disposition": f'attachment; filename="forge_replay_{session_id}.html"'},
            )
        lines = [
            f"# {session['title']}",
            "",
            f"- **Session ID**: `{session['id']}`",
            f"- **Workspace**: `{session['workspace']}`",
            f"- **Model**: `{session['provider']} / {session['model']}`",
            f"- **Sandbox**: `{session['sandbox_mode']}`",
            f"- **Tokens**: `{stats.get('total_tokens', 0)}` (KV-Cache `{str(stats['cache_hit_rate']) + '%' if stats.get('cache_hit_rate') is not None else 'N/A'}`, Est. Cost `${stats.get('estimated_cost_usd', 0):.4f}`)",
            "",
            "---",
            "",
        ]
        for m in msgs:
            role = m["role"]
            content = redact_text((m.get("content") or "").strip())
            if role == "user":
                lines.extend([f"## User (#{m['seq']})", "", content, ""])
            elif role == "assistant":
                lines.append(f"## ForgeAgent (#{m['seq']})")
                lines.append("")
                reasoning = redact_text((m.get("reasoning_content") or "").strip())
                if reasoning:
                    lines.extend(["<details><summary>Reasoning</summary>", "", reasoning[:6000], "", "</details>", ""])
                if content:
                    lines.extend([content, ""])
                tcs = m.get("tool_calls") or []
                if tcs:
                    names = ", ".join(f"`{tc['function']['name']}`" for tc in tcs)
                    lines.extend([f"> Tool calls: {names}", ""])
            elif role == "tool":
                tname = m.get("name") or "tool"
                lines.extend([f"### Tool Output: `{tname}`", "", "```text", content[:6000], "```", ""])
            elif role == "system":
                lines.extend([f"> **System**: {content.splitlines()[0] if content else ''}", ""])
        return {"session_id": session_id, "filename": f"forge_{session_id}.md", "markdown": "\n".join(lines)}

    @app.get("/api/sessions/{session_id}/files")
    async def list_session_workspace_files(session_id: str) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        ws = Path(session["workspace"]).resolve()
        files = await asyncio.to_thread(_list_safe_workspace_files, ws, 200)
        return {"workspace": str(ws), "files": files}

    @app.get("/api/sessions/{session_id}/file")
    async def read_session_workspace_file(session_id: str, path: str) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        ws = Path(session["workspace"]).resolve()
        try:
            target = resolve_safe_path(ws, path)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if _is_secret_path(path, target):
            raise HTTPException(status_code=403, detail="Access to sensitive secret file is blocked.")
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail=f"File '{path}' not found.")

        def _read_sess_preview() -> tuple[str, int, bool]:
            size = target.stat().st_size
            with target.open("rb") as fh:
                chunk = fh.read(_PREVIEW_MAX_BYTES + 1)
            raw_text = chunk[:_PREVIEW_MAX_BYTES].decode("utf-8", errors="replace")
            is_trunc = size > _PREVIEW_MAX_BYTES or len(raw_text) > 80_000
            return raw_text[:80_000], len(raw_text.splitlines()), is_trunc

        try:
            content, line_count, truncated = await asyncio.to_thread(_read_sess_preview)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to read file: {exc}") from exc
        return {
            "path": target.relative_to(ws).as_posix(),
            "content": content,
            "lines": line_count,
            "truncated": truncated,
        }

    @app.get("/api/sessions/{session_id}/checkpoints")
    async def list_session_checkpoints(
        session_id: str, run_id: str | None = None
    ) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        return {
            "checkpoints": store.list_checkpoints(
                session_id=session_id, run_id=run_id, include_content=False
            ),
            "snapshots": store.list_workspace_snapshots(session_id),
        }

    @app.get("/api/sessions/{session_id}/snapshots")
    async def list_session_snapshots(session_id: str) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        return {"snapshots": store.list_workspace_snapshots(session_id)}

    def snapshot_context(session_id: str, snapshot_id: str):
        session = store.get_session(session_id)
        snap = store.get_workspace_snapshot(snapshot_id)
        if not session or not snap or snap["session_id"] != session_id:
            raise HTTPException(status_code=404, detail="Workspace snapshot not found")
        if _active_run_for_session(session_id) or snap["restored"]:
            raise HTTPException(status_code=409, detail="任务正在运行或该快照已经恢复")
        return Path(session["workspace"]), snap

    @app.get("/api/sessions/{session_id}/snapshots/{snapshot_id}/preview")
    async def preview_session_snapshot(session_id: str, snapshot_id: str) -> dict:
        ws, snap = snapshot_context(session_id, snapshot_id)
        try:
            return await preview_restore(ws, snap["tree_sha"], snap["after_tree"])
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/sessions/{session_id}/snapshots/{snapshot_id}/restore")
    async def restore_session_snapshot(session_id: str, snapshot_id: str, req: SnapshotRestoreRequest) -> dict:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发恢复快照。"):
            ws, snap = snapshot_context(session_id, snapshot_id)

            def save_undo(current: str, projected: str) -> dict:
                return store.record_workspace_snapshot(
                    session_id=session_id, run_id=snap["run_id"], step=snap["step"],
                    trigger_tool="undo_restore", label=f"撤销恢复 {snapshot_id}",
                    tree_sha=current, after_tree=projected,
                )

            try:
                result = await apply_restore(ws, snap["tree_sha"], snap["after_tree"],
                                             req.preview_id, req.paths, save_undo)
            except (ValueError, OSError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            if not result["remaining"]:
                snap = store.mark_workspace_snapshot_restored(snapshot_id)
            return {"status": "restored", "message": f"已恢复 {len(result['paths'])} 个文件，已保存撤销快照",
                    "snapshot": snap, **result}

    # ==================== v0.54: WORKER HANDOFF PREVIEW / ADOPT / REJECT / UNDO / REVERIFY ====================
    def _handoff_context(session_id: str, handoff_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        session = store.get_session(session_id)
        handoff = store.get_worker_handoff(handoff_id)
        if not session or not handoff or handoff["session_id"] != session_id:
            raise HTTPException(status_code=404, detail="Worker handoff not found")
        return session, handoff

    @app.get("/api/sessions/{session_id}/handoffs")
    async def list_session_handoffs(session_id: str) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        ws = Path(session["workspace"])
        items = [
            await enrich_handoff_current_acceptance(ws, h)
            for h in store.list_worker_handoffs(session_id)
        ]
        return {"handoffs": items}

    @app.get("/api/sessions/{session_id}/handoffs/{handoff_id}/preview")
    async def preview_session_handoff(session_id: str, handoff_id: str) -> dict[str, Any]:
        session, handoff = _handoff_context(session_id, handoff_id)
        try:
            return await preview_worker_handoff(Path(session["workspace"]), handoff)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/sessions/{session_id}/handoffs/batch-adopt")
    async def batch_adopt_session_handoffs(
        session_id: str, req: WorkerHandoffBatchAdoptRequest
    ) -> Any:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发批量采纳交接。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            if _active_run_for_session(session_id):
                raise HTTPException(status_code=409, detail="任务正在运行，请等待结束后再批量采纳交接")
            ws = Path(session["workspace"])
            sandbox = create_sandbox(
                mode=session["sandbox_mode"],
                workspace_root=str(ws),
                docker_image=cfg.forge_docker_image,
                session_id=session_id,
                docker_pool=docker_pool,
            )
            verifier = PostToolHookRunner(post_hook_store)
            try:
                result = await batch_adopt_worker_handoffs(
                    store=store,
                    main_workspace=ws,
                    handoff_ids=req.handoff_ids,
                    sandbox=sandbox,
                    verifier=verifier,
                    run_verification=req.run_verification,
                    expected_session_id=session_id,
                )
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except BatchHandoffConflictError as exc:
                return JSONResponse(
                    status_code=409,
                    content={
                        "detail": str(exc),
                        "overlapping_paths": exc.overlapping_paths,
                    },
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except (ValueError, OSError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            enriched = [
                await enrich_handoff_current_acceptance(ws, h)
                for h in result["handoffs"]
            ]
            result["handoffs"] = enriched
            adopted_ids = list(result.get("handoff_ids") or req.handoff_ids)
            _audit_safe(
                event_type="handoff_adopted",
                actor="server",
                session_id=session_id,
                resource=f"batch:{len(adopted_ids)}",
                outcome="ok",
                detail={
                    "handoff_ids": adopted_ids,
                    "adopted_paths": list(result.get("adopted_paths") or []),
                    "run_verification": req.run_verification,
                },
            )
            return {
                "status": "adopted",
                "message": f"已原子批量采纳 {len(result['handoff_ids'])} 份交接（共 {len(result['adopted_paths'])} 个文件），已保存整批撤销快照",
                **result,
            }

    @app.post("/api/sessions/{session_id}/handoffs/{handoff_id}/adopt")
    async def adopt_session_handoff(
        session_id: str, handoff_id: str, req: WorkerHandoffAdoptRequest
    ) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发采纳交接。"):
            session, _ = _handoff_context(session_id, handoff_id)
            if _active_run_for_session(session_id):
                raise HTTPException(status_code=409, detail="任务正在运行，请等待结束后再采纳交接")
            ws = Path(session["workspace"])
            sandbox = create_sandbox(
                mode=session["sandbox_mode"],
                workspace_root=str(ws),
                docker_image=cfg.forge_docker_image,
                session_id=session_id,
                docker_pool=docker_pool,
            )
            verifier = PostToolHookRunner(post_hook_store)
            try:
                result = await adopt_worker_handoff(
                    store=store,
                    main_workspace=ws,
                    handoff_id=handoff_id,
                    preview_id=req.preview_id,
                    selected_paths=req.paths,
                    selected_hunks=req.hunks,
                    sandbox=sandbox,
                    verifier=verifier,
                    run_verification=req.run_verification,
                )
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except (ValueError, OSError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            result["handoff"] = await enrich_handoff_current_acceptance(ws, result["handoff"])
            _audit_safe(
                event_type="handoff_adopted",
                actor="server",
                session_id=session_id,
                resource=f"handoff:{handoff_id}",
                outcome="ok",
                detail={
                    "handoff_id": handoff_id,
                    "adopted_paths": list(result.get("adopted_paths") or []),
                    "run_verification": req.run_verification,
                },
            )
            return {
                "status": "adopted",
                "message": f"已采纳 {len(result['adopted_paths'])} 个文件，已保存撤销快照",
                **result,
            }

    @app.post("/api/sessions/{session_id}/handoffs/{handoff_id}/reject")
    async def reject_session_handoff(session_id: str, handoff_id: str) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发拒绝交接。"):
            session, _ = _handoff_context(session_id, handoff_id)
            if _active_run_for_session(session_id):
                raise HTTPException(status_code=409, detail="任务正在运行，请等待结束后再操作")
            try:
                result = reject_worker_handoff(store=store, handoff_id=handoff_id)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            result["handoff"] = await enrich_handoff_current_acceptance(Path(session["workspace"]), result["handoff"])
            return {"status": "rejected", "message": "已拒绝该 Worker 交接，主工作区未修改", **result}

    @app.post("/api/sessions/{session_id}/handoffs/{handoff_id}/undo")
    async def undo_session_handoff(session_id: str, handoff_id: str) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发撤销交接。"):
            session, _ = _handoff_context(session_id, handoff_id)
            if _active_run_for_session(session_id):
                raise HTTPException(status_code=409, detail="任务正在运行，请等待结束后再撤销")
            ws = Path(session["workspace"])
            try:
                result = await undo_worker_handoff(store=store, main_workspace=ws, handoff_id=handoff_id)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except (ValueError, OSError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            result["handoff"] = await enrich_handoff_current_acceptance(ws, result["handoff"])
            return {
                "status": "undone",
                "message": f"已撤销 {len(result['restored_paths'])} 个文件的交接改动",
                **result,
            }

    @app.post("/api/sessions/{session_id}/handoffs/{handoff_id}/reverify")
    async def reverify_session_handoff(session_id: str, handoff_id: str) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发复验交接。"):
            session, _ = _handoff_context(session_id, handoff_id)
            if _active_run_for_session(session_id):
                raise HTTPException(status_code=409, detail="任务正在运行，请等待结束后再复验")
            ws = Path(session["workspace"])
            sandbox = create_sandbox(
                mode=session["sandbox_mode"],
                workspace_root=str(ws),
                docker_image=cfg.forge_docker_image,
                session_id=session_id,
                docker_pool=docker_pool,
            )
            verifier = PostToolHookRunner(post_hook_store)
            try:
                result = await reverify_worker_handoff(
                    store=store,
                    main_workspace=ws,
                    handoff_id=handoff_id,
                    sandbox=sandbox,
                    verifier=verifier,
                )
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except (ValueError, OSError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            result["handoff"] = await enrich_handoff_current_acceptance(ws, result["handoff"])
            return result

    @app.get("/api/sessions/{session_id}/reviews")
    async def list_session_reviews(
        session_id: str,
        handoff_id: str = "",
        limit: int = 30,
    ) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        return {
            "reviews": store.list_code_reviews(
                session_id,
                handoff_id=handoff_id.strip(),
                limit=limit,
            )
        }

    async def _execute_code_review(
        session_id: str,
        *,
        handoff_id: str = "",
        focus_paths: list[str] | None = None,
        instructions: str = "",
        max_steps: int = 6,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        diff_text = ""
        eff_focus = list(focus_paths or [])
        eff_instructions = (instructions or "").strip()
        if handoff_id:
            _, handoff = _handoff_context(session_id, handoff_id)
            diff_text = str(handoff.get("patch_text") or "")
            if not eff_focus:
                eff_focus = list(handoff.get("changed_paths") or [])
            if not eff_instructions and handoff.get("task_prompt"):
                eff_instructions = f"Worker task: {handoff['task_prompt']}"

        try:
            review_llm = llm_config.build_role_client(
                "reviewer",
                provider=session["provider"],
                provider_id=session.get("provider_id") or None,
                fallback_model=session["model"] or None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        allowed, retry_after, reason = rate_limiter.check_and_consume_request(
            tenant_id=tenant_id, estimated_tokens=2000
        )
        if not allowed:
            closer = getattr(review_llm, "aclose", None)
            if callable(closer):
                await closer()
            raise HTTPException(
                status_code=429,
                detail=reason or "Rate limit exceeded",
                headers={"Retry-After": str(int(retry_after or 1))},
            )
        tokens_recorded = False
        try:
            ws = Path(session["workspace"])
            sandbox = create_sandbox(
                mode=session["sandbox_mode"],
                workspace_root=str(ws),
                docker_image=cfg.forge_docker_image,
                session_id=session_id,
                docker_pool=docker_pool,
            )
            reviewer = ReviewerSubagent(
                llm=review_llm,
                sandbox=sandbox,
                max_steps=max_steps,
                store=store,
                permission_store=permission_store,
                deny_data_dirs=(cfg.resolved_db_path().parent,),
            )
            report = await reviewer.review(
                diff_text=diff_text,
                focus_paths=eff_focus,
                instructions=eff_instructions,
                handoff_id=handoff_id,
                session_id=session_id,
                run_id=f"api_rev_{uuid.uuid4().hex[:8]}",
            )
            rate_limiter.record_token_usage(tenant_id, report.total_tokens)
            tokens_recorded = True
            return {"review": report.to_dict()}
        finally:
            if not tokens_recorded:
                rate_limiter.record_token_usage(tenant_id, 0)
            closer = getattr(review_llm, "aclose", None)
            if callable(closer):
                await closer()

    @app.post("/api/sessions/{session_id}/review")
    async def review_session_diff(
        session_id: str,
        req: CodeReviewRequest | None = None,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        body = req or CodeReviewRequest()
        return await _execute_code_review(
            session_id,
            handoff_id=body.handoff_id.strip(),
            focus_paths=body.focus_paths,
            instructions=body.instructions,
            max_steps=body.max_steps,
            tenant_id=x_tenant_id,
        )

    @app.post("/api/sessions/{session_id}/handoffs/{handoff_id}/review")
    async def review_session_handoff(
        session_id: str,
        handoff_id: str,
        req: CodeReviewRequest | None = None,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        body = req or CodeReviewRequest()
        return await _execute_code_review(
            session_id,
            handoff_id=handoff_id,
            focus_paths=body.focus_paths,
            instructions=body.instructions,
            max_steps=body.max_steps,
            tenant_id=x_tenant_id,
        )

    @app.post("/api/sessions/{session_id}/review-and-fix")
    async def review_and_fix_session_diff(
        session_id: str,
        req: ReviewSelfHealRequest | None = None,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        body = req or ReviewSelfHealRequest()
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发执行审查自动修复。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            if _active_run_for_session(session_id):
                raise HTTPException(status_code=409, detail="任务正在运行，请等待结束后再执行审查自动修复")
            try:
                heal_role_clients, owned_heal_clients = llm_config.build_role_clients(
                    provider=session["provider"],
                    provider_id=session.get("provider_id") or None,
                    fallback_model=session["model"] or None,
                )
                heal_llm = heal_role_clients["main"]
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            allowed, retry_after, reason = rate_limiter.check_and_consume_request(
                tenant_id=x_tenant_id, estimated_tokens=4000
            )
            if not allowed:
                await close_llm_clients(owned_heal_clients)
                raise HTTPException(
                    status_code=429,
                    detail=reason or "Rate limit exceeded",
                    headers={"Retry-After": str(int(retry_after or 1))},
                )
            tokens_recorded = False
            try:
                ws = Path(session["workspace"])
                sandbox = create_sandbox(
                    mode=session["sandbox_mode"],
                    workspace_root=str(ws),
                    docker_image=cfg.forge_docker_image,
                    session_id=session_id,
                    docker_pool=docker_pool,
                )
                pipeline = ReviewSelfHealPipeline(
                    llm=heal_llm,
                    reviewer_llm=heal_role_clients.get("reviewer"),
                    worker_llm=heal_role_clients.get("worker"),
                    sandbox=sandbox,
                    store=store,
                    review_max_steps=body.review_max_steps,
                    worker_max_steps=body.worker_max_steps,
                    permission_store=permission_store,
                    permission_mode=cfg.forge_permission_mode,
                    deny_data_dirs=(cfg.resolved_db_path().parent,),
                )
                report = await pipeline.run(
                    workspace_root=ws,
                    instructions=body.instructions,
                    focus_paths=body.focus_paths,
                    max_fix_rounds=body.max_fix_rounds,
                    verify_cmd=body.verify_cmd,
                    session_id=session_id,
                    run_id=f"api_heal_{uuid.uuid4().hex[:8]}",
                )
                rate_limiter.record_token_usage(x_tenant_id, report.total_tokens)
                tokens_recorded = True
                return {"pipeline": report.to_dict()}
            finally:
                if not tokens_recorded:
                    rate_limiter.record_token_usage(x_tenant_id, 0)
                await close_llm_clients(owned_heal_clients)

    @app.post("/api/sessions/{session_id}/checkpoints/{checkpoint_id}/rollback")
    async def rollback_session_checkpoint(
        session_id: str, checkpoint_id: str
    ) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发回滚检查点。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            if _active_run_for_session(session_id):
                raise HTTPException(
                    status_code=409,
                    detail="该会话有任务正在运行，请等待完成或取消后再回滚检查点。",
                )
            cp = store.get_checkpoint(checkpoint_id)
            if not cp or cp["session_id"] != session_id:
                raise HTTPException(status_code=404, detail="Checkpoint not found")
            try:
                res = rollback_checkpoint(store, Path(session["workspace"]), checkpoint_id)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            return res

    @app.post("/api/sessions/{session_id}/runs/{run_id}/rollback")
    async def rollback_session_run(session_id: str, run_id: str) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发回滚运行改动。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            if _active_run_for_session(session_id):
                raise HTTPException(
                    status_code=409,
                    detail="该会话有任务正在运行，请等待完成或取消后再回滚运行改动。",
                )
            try:
                rolled = rollback_run_checkpoints(
                    store, Path(session["workspace"]), session_id=session_id, run_id=run_id
                )
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            return {"run_id": run_id, "rolled_back_count": len(rolled), "results": rolled}

    @app.post("/api/sessions/{session_id}/rewind")
    async def rewind_session(session_id: str, req: RewindSessionRequest) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发回溯。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            if not await _cancel_session_active_run(session_id):
                raise HTTPException(
                    status_code=409,
                    detail="该会话的活动任务尚未停止，请稍后再执行回溯。",
                )
            rolled_files: list[dict[str, Any]] = []
            if req.rollback_files:
                messages = store.get_messages(session_id, include_compacted=True)
                cutoff = next((m["created_at"] for m in messages if m["seq"] > req.up_to_seq), None)
                cps = store.list_checkpoints(session_id, include_content=True)
                selected = [cp for cp in cps if not cp["rolled_back"] and cp["tool_name"] != "undo_rollback"
                            and (req.up_to_seq == 0 or (cutoff and cp["created_at"] >= cutoff))]
                try:
                    rolled_files = rollback_batch(store, Path(session["workspace"]), selected)
                except PermissionError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
                except (ValueError, OSError) as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
            info = store.rewind_session(session_id, up_to_seq=req.up_to_seq)
            return {**info, "rolled_back_files": rolled_files}

    @app.post("/api/sessions/{session_id}/fork")
    async def fork_session(session_id: str, req: ForkSessionRequest) -> dict[str, Any]:
        up_to = req.up_to_seq
        if up_to is None:
            msgs = store.get_messages(session_id, include_compacted=True)
            up_to = int(msgs[-1]["seq"]) if msgs else 0
        try:
            forked = store.fork_session(
                source_session_id=session_id,
                up_to_seq=up_to,
                title=req.title,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"session": forked}

    @app.post("/api/sessions/{session_id}/queue")
    async def enqueue_prompt(session_id: str, req: QueuedPrompt) -> dict[str, Any]:
        if not store.get_session(session_id):
            raise HTTPException(status_code=404, detail="Session not found")
        return {"id": store.queue_prompt(session_id, req.prompt), "prompt": req.prompt}

    @app.delete("/api/sessions/{session_id}/queue/{item_id}")
    async def dequeue_prompt(session_id: str, item_id: int) -> dict[str, bool]:
        return {"removed": store.dequeue(session_id, item_id)}

    @app.post("/api/sessions/{session_id}/drafts")
    async def create_session_draft(session_id: str, req: QueuedPrompt) -> dict[str, Any]:
        if not store.get_session(session_id):
            raise HTTPException(status_code=404, detail="Session not found")
        try:
            draft_id = store.save_draft(session_id, req.prompt)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"id": draft_id, "prompt": req.prompt.strip()}

    @app.delete("/api/sessions/{session_id}/drafts/{draft_id}")
    async def delete_session_draft(session_id: str, draft_id: int) -> dict[str, bool]:
        return {"removed": store.dequeue(session_id, draft_id)}

    @app.get("/api/sessions/{session_id}/recovery")
    async def get_session_recovery(session_id: str) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        running_id = _active_run_for_session(session_id)
        return inspect_session_recovery(
            store, session_id, Path(session["workspace"]), active_run_id=running_id
        )

    @app.post("/api/sessions/{session_id}/reverify")
    async def reverify(session_id: str) -> dict[str, Any]:
        async with _session_exclusive(session_id, "该会话正在执行其他操作，无法并发复验。"):
            session = store.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")
            progress = store.run_progress(session_id)
            if _active_run_for_session(session_id) or not progress or progress["phase"] != "completed":
                raise HTTPException(status_code=409, detail="Only an idle completed run can be checked again")
            sandbox = create_sandbox(
                mode=session["sandbox_mode"], workspace_root=session["workspace"],
                docker_image=cfg.forge_docker_image, session_id=session_id, docker_pool=docker_pool,
            )
            rid = "check_" + uuid.uuid4().hex[:10]
            task = asyncio.create_task(PostToolHookRunner(post_hook_store).run_stop_hooks(
                workspace_root=sandbox.workspace_root, sandbox=sandbox,
            ))
            active_run_tasks[rid] = task
            active_session_runs[session_id] = rid

            def _cleanup_reverify(done_task: asyncio.Task[Any]) -> None:
                if active_run_tasks.get(rid) is done_task:
                    active_run_tasks.pop(rid, None)
                if active_session_runs.get(session_id) == rid:
                    active_session_runs.pop(session_id, None)

            task.add_done_callback(_cleanup_reverify)
            try:
                results = await task
                if not results:
                    raise HTTPException(status_code=409, detail="请先在设置中配置 Stop 验收命令")
                passed = all(r.passed for r in results)
                acceptance = "verified" if passed else "failed"
                metadata = {"hook_event": "Stop", "results": [r.to_dict() for r in results]}
                store.add_trace(session_id, progress["run_id"], progress["step"], "hook",
                                "reverify", "ok" if passed else "blocked", sum(r.latency_ms for r in results),
                                metadata=metadata)
                store.record_progress(session_id, progress["run_id"], "completed", progress["step"],
                                      acceptance=acceptance, revision=results[0].revision if passed else "")
                return {"acceptance": acceptance, **metadata}
            except asyncio.CancelledError:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                raise
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                active_run_tasks.pop(rid, None)
                if active_session_runs.get(session_id) == rid:
                    active_session_runs.pop(session_id, None)

    @app.post("/api/sessions/{session_id}/runs")
    async def start_run(
        session_id: str,
        req: StartRunRequest,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        session = store.get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")

        existing_rid = _active_run_for_session(session_id)
        if existing_rid:
            raise HTTPException(
                status_code=409,
                detail=f"Session already has an active run ({existing_rid}). Cancel or wait for it to finish.",
            )

        # Validate optional multimodal image attachments (max 4, data:image/* only)
        safe_images: list[dict[str, str]] = []
        for img in (req.images or [])[:4]:
            if isinstance(img, dict):
                url = str(img.get("data_url") or "").strip()
                if url.startswith("data:image/") and len(url) <= 6_000_000:
                    safe_images.append({"name": str(img.get("name") or "image")[:80], "data_url": url})

        if safe_images:
            sess_model, sess_url = _session_model_context(session)
            if sess_model:
                known = resolve_model_limits(sess_model, base_url=sess_url)
                if known.supports_vision is False:
                    raise HTTPException(
                        status_code=400,
                        detail=f"当前模型 '{sess_model}' 不支持图片/视觉输入（来源: {known.source}），请切换支持多模态的模型或移除图片后重试。",
                    )

        # Validate LLM client configuration BEFORE consuming RPM/TPM so 400 errors never drain quotas
        try:
            role_clients, owned_llm_clients = llm_config.build_role_clients(
                provider=session["provider"],
                provider_id=session.get("provider_id") or None,
                fallback_model=session["model"] or None,
            )
            llm = role_clients["main"]
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        run_id = ""
        worker_started = False
        quota_consumed = False
        try:
            async with _session_exclusive(session_id, "该会话正在执行其他操作，请等待完成后再启动新任务。"):
                session = store.get_session(session_id)
                if not session:
                    raise HTTPException(status_code=404, detail="Session not found")
                if _active_run_for_session(session_id):
                    raise HTTPException(status_code=409, detail="该会话已有任务在运行")

                allowed, retry_after, reason = rate_limiter.check_and_consume_request(tenant_id=x_tenant_id)
                if not allowed:
                    raise HTTPException(
                        status_code=429,
                        detail=reason,
                        headers={"Retry-After": str(max(1, int(retry_after)))},
                    )
                quota_consumed = True

                sandbox = create_sandbox(
                    mode=session["sandbox_mode"],
                    workspace_root=session["workspace"],
                    docker_image=cfg.forge_docker_image,
                    session_id=session_id,
                    docker_pool=docker_pool,
                )
                harness, _ = assemble_harness(
                    cfg=cfg,
                    llm=llm,
                    sandbox=sandbox,
                    store=store,
                    approvals=approvals,
                    require_approval_for_edits=req.require_approval_for_edits,
                    plan_only=req.plan_only,
                    agent_mode=req.agent_mode,
                    permission_mode=req.permission_mode,
                    mcp_manager=mcp_manager,
                    enable_explorer=req.enable_explorer,
                    telemetry_exporter=telemetry,
                    permission_store=permission_store,
                    post_hook_store=post_hook_store,
                    session_id=session_id,
                    explorer_llm=role_clients.get("explorer"),
                    reviewer_llm=role_clients.get("reviewer"),
                    worker_llm=role_clients.get("worker"),
                    compactor_llm=role_clients.get("compactor"),
                )

                run_id = f"run_{uuid.uuid4().hex[:10]}"
                channel = _RunChannel(run_id)
                channels[run_id] = channel
                _prune_completed_channels(channels)

                # Auto-title fresh sessions from their first prompt (just like ChatGPT / Claude)
                if len(store.get_messages(session_id, include_compacted=True)) == 0:
                    ws_name = Path(session["workspace"]).name
                    if session["title"].startswith(f"{ws_name} (") or session["title"].startswith("Session "):
                        clean_title = " ".join(req.prompt.strip().split())
                        if len(clean_title) > 32:
                            clean_title = clean_title[:32] + "…"
                        if clean_title:
                            store.update_session(session_id, title=clean_title)

                # Expand custom workspace/built-in `/cmd [args]` or MCP `/mcp__<server>__<prompt>` templates
                effective_prompt = req.prompt
                stripped_prompt = req.prompt.strip()
                if stripped_prompt.startswith("/"):
                    parts = stripped_prompt.split(None, 1)
                    cmd_slug = parts[0][1:].lower()
                    cmd_args = parts[1] if len(parts) > 1 else ""
                    matched_cmd = SlashCommandRegistry(Path(session["workspace"])).get(cmd_slug)
                    if matched_cmd is not None:
                        effective_prompt = matched_cmd.expand(cmd_args)
                    else:
                        matched_mcp = mcp_manager.find_prompt_by_slash_name(cmd_slug)
                        if matched_mcp is not None:
                            arg_map: dict[str, str] = {}
                            if cmd_args.strip() and matched_mcp.arguments:
                                first_arg = str(matched_mcp.arguments[0].get("name") or "").strip()
                                if first_arg:
                                    arg_map[first_arg] = cmd_args.strip()
                            try:
                                effective_prompt = _bound_mcp_prompt(
                                    await mcp_manager.get_prompt(
                                        matched_mcp.server_name, matched_mcp.name, arg_map or None
                                    )
                                )
                            except Exception:
                                pass

                async def publish_progress(event: AgentEvent) -> None:
                    if not shutting_down and (
                        event.type in {
                            EventType.STEP_STARTED, EventType.TOOL_CALL_REQUESTED, EventType.TOOL_RESULT,
                            EventType.APPROVAL_REQUIRED, EventType.APPROVAL_RESOLVED,
                            EventType.RUN_COMPLETED, EventType.RUN_CANCELLED, EventType.RUN_FAILED,
                        }
                        or (
                            event.type == EventType.POST_HOOK_RESULT
                            and (event.payload.get("hook_event") == "Stop" or event.payload.get("tool_name") == "stop_gate")
                        )
                    ):
                        data = event.payload
                        phase = data.get("status", event.type.value) if event.type == EventType.RUN_COMPLETED else event.type.value
                        store.record_progress(session_id, run_id, phase, event.step,
                                              data.get("tool_name") or data.get("name") or "",
                                              data.get("acceptance", ""), data.get("revision", ""))
                    await channel.publish(event)

                prev_recovery = inspect_session_recovery(
                    store, session_id, Path(session["workspace"]), active_run_id=None
                )

                llm_closed = False
                tokens_recorded = False

                async def _close_llm_once() -> None:
                    nonlocal llm_closed
                    if llm_closed:
                        return
                    llm_closed = True
                    await close_llm_clients(owned_llm_clients)

                async def _worker() -> None:
                    nonlocal tokens_recorded
                    try:
                        result = await harness.run(
                            session_id=session_id,
                            user_input=effective_prompt,
                            on_event=publish_progress,
                            run_id=run_id,
                            images=safe_images or None,
                            required_task_ids=req.required_task_ids,
                            require_verification=req.require_verification,
                            recovery_context=prev_recovery,
                        )
                        rate_limiter.record_token_usage(x_tenant_id, result.total_tokens)
                        tokens_recorded = True
                    except asyncio.CancelledError:
                        if not channel.done:
                            await publish_progress(
                                AgentEvent(
                                    type=EventType.RUN_CANCELLED,
                                    session_id=session_id,
                                    run_id=run_id,
                                    step=0,
                                    payload={"reason": "Run cancelled."},
                                )
                            )
                    except Exception as exc:
                        if not channel.done:
                            await publish_progress(
                                AgentEvent(
                                    type=EventType.RUN_FAILED,
                                    session_id=session_id,
                                    run_id=run_id,
                                    step=0,
                                    payload={"error": redact_text(f"{type(exc).__name__}: {exc}")},
                                )
                            )
                    finally:
                        if not tokens_recorded:
                            rate_limiter.record_token_usage(x_tenant_id, 0)
                            tokens_recorded = True
                        if not channel.done:
                            channel.close()
                        active_run_tasks.pop(run_id, None)
                        if active_session_runs.get(session_id) == run_id:
                            active_session_runs.pop(session_id, None)
                        await _close_llm_once()

                try:
                    store.begin_run(session_id, run_id, req.prompt, req.queue_id)
                except ValueError as exc:
                    raise HTTPException(status_code=409, detail=str(exc)) from exc
                active_session_runs[session_id] = run_id
                worker_task = asyncio.create_task(_worker())
                active_run_tasks[run_id] = worker_task

                # Safety-net callback: runs EVEN IF `worker_task` is cancelled before its first step enters `try/finally`
                def _cleanup_run_task(done_task: asyncio.Task[Any]) -> None:
                    nonlocal tokens_recorded
                    if not tokens_recorded:
                        rate_limiter.record_token_usage(x_tenant_id, 0)
                        tokens_recorded = True
                    if not channel.done:
                        channel.close()
                    if active_run_tasks.get(run_id) is done_task:
                        active_run_tasks.pop(run_id, None)
                    if active_session_runs.get(session_id) == run_id:
                        active_session_runs.pop(session_id, None)
                    approvals.cancel_for_run(run_id)
                    if not llm_closed:
                        try:
                            loop = asyncio.get_running_loop()
                            close_t = loop.create_task(_close_llm_once())
                            _bg_cleanup_tasks.add(close_t)
                            close_t.add_done_callback(_bg_cleanup_tasks.discard)
                        except RuntimeError:
                            pass

                worker_task.add_done_callback(_cleanup_run_task)
                worker_started = True
                return {"run_id": run_id, "session_id": session_id, "tenant_id": x_tenant_id}
        finally:
            if not worker_started:
                if quota_consumed:
                    rate_limiter.record_token_usage(x_tenant_id, 0)
                if run_id:
                    channels.pop(run_id, None)
                await close_llm_clients(owned_llm_clients)

    @app.post("/api/runs/{run_id}/cancel")
    async def cancel_run(run_id: str) -> dict[str, Any]:
        task = active_run_tasks.get(run_id)
        if task is None or task.done():
            return {"run_id": run_id, "status": "not_running"}
        # Cancel the asyncio task first so any pending `await fut` raises CancelledError cleanly
        task.cancel()
        approvals.cancel_for_run(run_id)
        return {"run_id": run_id, "status": "cancelling"}

    @app.get("/api/runs/{run_id}/events")
    async def stream_run_events(
        run_id: str,
        after_id: int = 0,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        channel = channels.get(run_id)
        if channel is None:
            raise HTTPException(status_code=404, detail="Run not found")

        resume_from = after_id
        if last_event_id:
            try:
                resume_from = max(resume_from, int(last_event_id.strip()))
            except ValueError:
                pass

        async def event_generator() -> AsyncIterator[str]:
            async for item in channel.subscribe(after_id=resume_from):
                if item is None:
                    yield ": keepalive\n\n"
                else:
                    ev_id, event = item
                    yield event.to_sse(event_id=ev_id)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/approvals/{approval_id}")
    async def resolve_approval(
        approval_id: str, req: ApprovalDecisionRequest
    ) -> dict[str, Any]:
        pending_req = approvals.get_request(approval_id)
        ok = approvals.resolve(approval_id, approved=req.approved, comment=req.comment)
        if not ok:
            stored_apr = store.get_approval_request(approval_id)
            if stored_apr is not None:
                st = str(stored_apr.get("status") or "")
                if st in {"pending", "expired"}:
                    if st == "pending":
                        store.update_approval_status(approval_id, "expired", comment="进程中断，旧审批已失效")
                    raise HTTPException(
                        status_code=409,
                        detail="该审批请求因进程中断已失效（expired），禁止继续执行旧操作",
                    )
                raise HTTPException(
                    status_code=409,
                    detail=f"该审批请求已处理完毕（{st}）",
                )
            raise HTTPException(
                status_code=404, detail="Approval request not found or already resolved"
            )
        # Only persist a permanent allow rule AFTER the live approval future succeeded!
        saved_rule = ""
        if pending_req is not None and req.approved and req.remember_rule:
            saved_rule = derive_permission_rule(pending_req.tool_name, pending_req.arguments)
            permission_store.add_rule("allow", saved_rule)
        return {
            "approval_id": approval_id,
            "approved": req.approved,
            "status": "resolved",
            "saved_rule": saved_rule,
        }

    @app.get("/api/permissions")
    async def get_permissions() -> dict[str, Any]:
        rules = permission_store.load()
        return {
            "allow": rules.allow,
            "deny": rules.deny,
            "presets": [
                {"label": "允许所有 pytest", "kind": "allow", "rule": "run_bash:pytest*"},
                {"label": "允许 npm/pnpm 测试", "kind": "allow", "rule": "run_bash:npm test*"},
                {"label": "允许修改 src/ 文件", "kind": "allow", "rule": "edit_file:src/*"},
                {"label": "允许读取 Python 文档", "kind": "allow", "rule": "web_fetch:docs.python.org*"},
                {"label": "禁止 git push", "kind": "deny", "rule": "run_bash:git push*"},
            ],
        }

    @app.post("/api/permissions")
    async def add_permission_rule(req: PermissionRuleRequest) -> dict[str, Any]:
        try:
            rules = permission_store.add_rule(req.kind, req.rule)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"allow": rules.allow, "deny": rules.deny, "added": req.rule.strip()}

    @app.delete("/api/permissions")
    async def delete_permission_rule(kind: str = "allow", rule: str = "") -> dict[str, Any]:
        if not rule.strip():
            raise HTTPException(status_code=400, detail="Query param 'rule' is required.")
        rules = permission_store.remove_rule(kind, rule)
        return {"allow": rules.allow, "deny": rules.deny, "removed": rule.strip()}

    @app.get("/api/hooks")
    async def list_post_hooks() -> dict[str, Any]:
        return {
            "hooks": [h.to_dict() for h in post_hook_store.load()],
            "builtin": ["syntax:python (ast)", "syntax:json", "syntax:toml"],
            "presets": [
                {"name": "Pytest 快速回归", "event": "PostToolUse", "matcher": "edit_file|write_file|multi_edit", "command": "python -m pytest -q"},
                {"name": "Ruff 静态检查", "event": "PostToolUse", "matcher": "edit_file|write_file|multi_edit", "command": "ruff check {path}"},
                {"name": "Stop: Pytest 验收门禁", "event": "Stop", "matcher": "*", "command": "python -m pytest -q"},
            ],
        }

    @app.post("/api/hooks")
    async def create_post_hook(req: CreatePostHookRequest) -> dict[str, Any]:
        try:
            hooks = post_hook_store.add_hook(
                name=req.name,
                matcher=req.matcher,
                command=req.command,
                timeout=req.timeout,
                event=req.event,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"hooks": [h.to_dict() for h in hooks]}

    @app.patch("/api/hooks/{hook_id}")
    async def toggle_post_hook(hook_id: str, req: TogglePostHookRequest) -> dict[str, Any]:
        hooks = post_hook_store.toggle_hook(hook_id, enabled=req.enabled)
        return {"hooks": [h.to_dict() for h in hooks]}

    @app.delete("/api/hooks/{hook_id}")
    async def delete_post_hook(hook_id: str) -> dict[str, Any]:
        hooks = post_hook_store.remove_hook(hook_id)
        return {"hooks": [h.to_dict() for h in hooks]}

    @app.get("/api/workspace/repomap")
    async def get_workspace_repomap(
        workspace: str = "",
        query: str = "",
        max_files: int = 24,
        max_chars: int = 3600,
    ) -> dict[str, Any]:
        ws = _resolve_workspace_dir(workspace)
        res = await asyncio.to_thread(
            build_repo_map,
            ws,
            query=query,
            max_files=min(50, max(1, max_files)),
            max_chars=min(8000, max(400, max_chars)),
            deny_data_dirs=(cfg.resolved_db_path().parent,),
        )
        return {
            "workspace": str(ws),
            "text": res.text,
            "files_indexed": res.files_indexed,
            "files_shown": res.files_shown,
            "symbols_count": res.symbols_count,
            "truncated": res.truncated,
            "entries": res.entries,
        }

    # ==================== PHASE 3: MINI-SWE-BENCH EVALUATION ====================
    @app.get("/api/eval/tasks")
    async def list_eval_tasks() -> dict[str, Any]:
        return {
            "tasks": [t.to_public_dict() for t in BENCHMARK_TASKS],
            "strategies": [s.to_dict() for s in EVAL_STRATEGIES.values()],
        }

    @app.get("/api/eval/runs")
    async def list_eval_runs() -> dict[str, Any]:
        return {"runs": eval_runner.list_runs()}

    @app.get("/api/eval/runs/{eval_id}")
    async def get_eval_run(eval_id: str) -> dict[str, Any]:
        data = eval_runner.get_run(eval_id)
        if not data:
            raise HTTPException(status_code=404, detail="Evaluation run not found")
        return {"run": data, "markdown": format_markdown_report(data)}

    @app.post("/api/eval/runs")
    async def start_eval_run(
        req: StartEvalRequest,
        x_tenant_id: str = Header(default="default"),
    ) -> dict[str, Any]:
        chosen_provider = req.provider or llm_config.provider
        if not llm_config.has_available_llm():
            raise HTTPException(
                status_code=400,
                detail="尚未配置可用的模型供应商或 API Key，请先添加并启用模型供应商。",
            )
        for sid in req.strategies:
            if sid not in EVAL_STRATEGIES:
                raise HTTPException(status_code=400, detail=f"Unknown strategy: {sid}")

        allowed, retry_after, reason = rate_limiter.check_and_consume_request(
            tenant_id=x_tenant_id, estimated_tokens=2000
        )
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=reason,
                headers={"Retry-After": str(max(1, int(retry_after)))},
            )

        eval_id = f"eval_{uuid.uuid4().hex[:10]}"
        ch = _EvalChannel(eval_id)
        eval_channels[eval_id] = ch
        _prune_completed_channels(eval_channels)
        eval_tokens_settled = False

        billed_eval_units: set[tuple[str, str, int]] = set()

        def _field(item: Any, name: str, default: Any = None) -> Any:
            if isinstance(item, dict):
                return item.get(name, default)
            return getattr(item, name, default)

        def _eval_unit_key(outcome: Any) -> tuple[str, str, int]:
            return (
                str(_field(outcome, "strategy_id", "") or ""),
                str(_field(outcome, "task_id", "") or ""),
                int(_field(outcome, "trial", 1) or 1),
            )

        def _record_single_eval_outcome(outcome: Any, default_model: str) -> bool:
            record_usage = getattr(store, "record_external_usage", None)
            if not callable(record_usage):
                return False
            try:
                steps = int(_field(outcome, "steps", 0) or 0)
                raw_calls = _field(outcome, "calls", None)
                calls = int(raw_calls) if raw_calls is not None else max(1, steps)
                prompt_tokens = int(_field(outcome, "prompt_tokens", 0) or 0)
                completion_tokens = int(_field(outcome, "completion_tokens", 0) or 0)
                cached_tokens = int(_field(outcome, "cached_tokens", 0) or 0)
                cost_usd = float(
                    _field(outcome, "estimated_cost_usd", _field(outcome, "cost_usd", 0.0)) or 0.0
                )
                cache_prompt_tokens = int(_field(outcome, "cache_prompt_tokens", 0) or 0)
                cache_warm = bool(_field(outcome, "cache_warm", False))
                raw_cache_reported = _field(outcome, "cache_reported", None)
                cache_reported = (
                    bool(raw_cache_reported)
                    if raw_cache_reported is not None
                    else bool(cache_prompt_tokens > 0 or cached_tokens > 0 or cache_warm)
                )
                record_usage(
                    kind="llm",
                    model=str(_field(outcome, "model", None) or default_model),
                    calls=max(0, calls),
                    prompt_tokens=max(0, prompt_tokens),
                    completion_tokens=max(0, completion_tokens),
                    cached_tokens=max(0, cached_tokens),
                    cost_usd=max(0.0, cost_usd),
                    price_revision="external",
                    created_at=_field(outcome, "created_at", None)
                    or datetime.now(timezone.utc).isoformat(),
                    cache_reported=cache_reported,
                    cache_warm=cache_warm,
                )
                return True
            except Exception:
                return False

        eval_resolved_model: str | None = req.model

        def _record_eval_usage(eval_res: Any) -> int:
            """Fallback sweep for any completed evaluation cases not already billed live."""
            outcomes = getattr(eval_res, "outcomes", None)
            if outcomes is None and isinstance(eval_res, dict):
                outcomes = eval_res.get("outcomes")
            if not isinstance(outcomes, (list, tuple)):
                return 0
            default_model = (
                getattr(eval_res, "model", None)
                or (eval_res.get("model") if isinstance(eval_res, dict) else None)
                or eval_resolved_model
                or req.model
                or llm_config.effective_default_model()
                or "unknown"
            )
            recorded = 0
            for outcome in outcomes:
                key = _eval_unit_key(outcome)
                if key in billed_eval_units:
                    continue
                if _record_single_eval_outcome(outcome, str(default_model)):
                    billed_eval_units.add(key)
                    recorded += 1
            return recorded

        async def _on_eval_progress(ev: str, payload: dict[str, Any]) -> None:
            """Publish SSE progress and bill each completed task to usage_ledger immediately."""
            nonlocal eval_resolved_model
            if ev == "eval_started" and isinstance(payload, dict) and payload.get("model"):
                eval_resolved_model = str(payload["model"])
            if ev == "task_completed" and isinstance(payload, dict) and payload.get("outcome") is not None:
                outcome = payload["outcome"]
                key = _eval_unit_key(outcome)
                if key not in billed_eval_units:
                    # Single event-loop thread: mark before awaiting to_thread so duplicate
                    # frames or concurrent completions never double-bill the same unit.
                    billed_eval_units.add(key)
                    default_model = eval_resolved_model or req.model or llm_config.effective_default_model() or "unknown"
                    ok = await asyncio.to_thread(_record_single_eval_outcome, outcome, str(default_model))
                    if not ok:
                        billed_eval_units.discard(key)
            await ch.publish(ev, payload)

        async def _eval_worker() -> None:
            nonlocal eval_tokens_settled
            try:
                eval_res = await eval_runner.run_benchmark(
                    strategy_ids=req.strategies,
                    task_ids=req.task_ids,
                    provider=chosen_provider,
                    provider_id=req.provider_id,
                    model=req.model,
                    sandbox_mode=req.sandbox_mode,
                    max_concurrency=req.max_concurrency,
                    on_progress=_on_eval_progress,
                    eval_id=eval_id,
                )
                total_eval_tokens = 0
                aggregates = getattr(eval_res, "aggregates", None)
                if aggregates is not None:
                    total_eval_tokens = sum(
                        int(
                            (a.get("total_tokens") if isinstance(a, dict) else getattr(a, "total_tokens", 0))
                            or 0
                        )
                        for a in (aggregates or ())
                    )
                elif isinstance(eval_res, dict):
                    if isinstance(eval_res.get("aggregates"), list):
                        total_eval_tokens = sum(
                            int(a.get("total_tokens") or 0)
                            for a in eval_res["aggregates"]
                            if isinstance(a, dict)
                        )
                    else:
                        for s_item in (eval_res.get("summary") or {}).values():
                            if isinstance(s_item, dict):
                                total_eval_tokens += int(s_item.get("total_tokens") or 0)
                await asyncio.to_thread(_record_eval_usage, eval_res)
                rate_limiter.record_token_usage(x_tenant_id, total_eval_tokens)
                eval_tokens_settled = True
            except asyncio.CancelledError:
                await ch.publish("eval_cancelled", {"eval_id": eval_id, "reason": "Evaluation cancelled by user."})
            except Exception as exc:
                await ch.publish("eval_failed", {"eval_id": eval_id, "error": redact_text(f"{type(exc).__name__}: {exc}")})
            finally:
                if not eval_tokens_settled:
                    rate_limiter.record_token_usage(x_tenant_id, 0)
                    eval_tokens_settled = True
                if not ch.done:
                    ch.close()
                active_eval_tasks.pop(eval_id, None)

        eval_task = asyncio.create_task(_eval_worker())
        active_eval_tasks[eval_id] = eval_task

        def _cleanup_eval_task(done_task: asyncio.Task[Any]) -> None:
            nonlocal eval_tokens_settled
            if not eval_tokens_settled:
                rate_limiter.record_token_usage(x_tenant_id, 0)
                eval_tokens_settled = True
            if not ch.done:
                ch.close()
            if active_eval_tasks.get(eval_id) is done_task:
                active_eval_tasks.pop(eval_id, None)

        eval_task.add_done_callback(_cleanup_eval_task)
        return {"eval_id": eval_id, "status": "started"}

    @app.post("/api/eval/runs/{eval_id}/cancel")
    async def cancel_eval_run(eval_id: str) -> dict[str, Any]:
        task = active_eval_tasks.get(eval_id)
        if task is None or task.done():
            return {"eval_id": eval_id, "status": "not_running"}
        task.cancel()
        return {"eval_id": eval_id, "status": "cancelling"}

    @app.get("/api/eval/runs/{eval_id}/events")
    async def stream_eval_events(
        eval_id: str,
        after_id: int = 0,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        ch = eval_channels.get(eval_id)
        if ch is None:
            raise HTTPException(status_code=404, detail="Evaluation stream not found")

        resume_from = after_id
        if last_event_id:
            try:
                resume_from = max(resume_from, int(last_event_id.strip()))
            except ValueError:
                pass

        async def _gen() -> AsyncIterator[str]:
            async for item in ch.subscribe(after_id=resume_from):
                if item is None:
                    yield ": keepalive\n\n"
                else:
                    ev_id, ev_name, payload = item
                    yield f"id: {ev_id}\nevent: {ev_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # ==================== PHASE 4: GOVERNANCE & OPENTELEMETRY ====================
    @app.get("/api/governance/quotas")
    async def get_governance_quotas() -> dict[str, Any]:
        return rate_limiter.snapshot()

    @app.get("/api/telemetry/spans")
    async def get_telemetry_spans(limit: int = 50) -> dict[str, Any]:
        spans = await asyncio.to_thread(telemetry.read_recent_spans, limit)
        return {
            "spans": spans,
            "otlp_endpoint": cfg.forge_otlp_endpoint or None,
        }

    return app
