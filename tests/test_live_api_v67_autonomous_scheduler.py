"""v0.67.0 Live Acceptance Tests: persistent autonomous scheduler and background job engine.

Four real cloud LLM acceptance tests through the Aliyun Qianwen gateway
(``deepseek-v4.1-flash-1214``). Every test uses its own temporary SQLite database and workspace
under ``tmp_path`` and isolates ``FORGE_DATA_DIR`` / ``FORGE_DB_PATH`` / ``FORGE_ENABLE_SCHEDULER``
so the real AppData and repository ``.forge/forge.db`` are never touched.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.core.llm import OpenAICompatibleClient
from forge_agent.core.redaction import redact_text
from forge_agent.core.scheduler import (
    JOB_TYPES,
    SCHEDULER_PERMISSION_MODES,
    CronSchedule,
    JobScheduler,
    ScheduleValidationError,
)
from forge_agent.storage.store import SessionStore
from tests.conftest import LiveLLMConfig, make_live_settings

pytestmark = pytest.mark.live

_REPO_ROOT = Path(__file__).resolve().parent.parent
_UTC = timezone.utc
_SYNTHETIC_KEY = "sk-" + "v67fixture" + "synthetic" + "0" * 20


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _guard_target(live_cfg: LiveLLMConfig) -> None:
    base_l = (live_cfg.base_url or "").lower()
    assert "api.deepseek.com" not in base_l, "Must not call DeepSeek official API"
    assert "ollama" not in base_l, "Must not use local Ollama"
    assert "qianwenaiapi.com" in base_l, "Must use the configured Aliyun Qianwen gateway"
    assert live_cfg.api_key.strip(), "Cloud API key is required"
    assert live_cfg.model == "deepseek-v4.1-flash-1214", live_cfg.model


def _live_llm(live_cfg: LiveLLMConfig) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(
        api_key=live_cfg.api_key,
        base_url=live_cfg.base_url,
        model=live_cfg.model,
        temperature=0.0,
    )


def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Isolate AppData + scheduler env so nothing touches the real user profile."""
    appdata = tmp_path / "appdata"
    appdata.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("FORGE_DATA_DIR", str(appdata))
    monkeypatch.setenv("FORGE_DESKTOP_MODE", "0")
    monkeypatch.delenv("FORGE_ENABLE_SCHEDULER", raising=False)
    monkeypatch.delenv("FORGE_SCHEDULER_ALLOWED_ROOTS", raising=False)
    return appdata


def _cli_env(db_path: Path, *, live_cfg: LiveLLMConfig | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["FORGE_DB_PATH"] = str(db_path)
    env["FORGE_DATA_DIR"] = str(db_path.parent / "appdata")
    env["FORGE_DESKTOP_MODE"] = "0"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env.pop("FORGE_ENABLE_SCHEDULER", None)
    if live_cfg is not None:
        env["OPENAI_API_KEY"] = live_cfg.api_key
        env["OPENAI_BASE_URL"] = live_cfg.base_url
        env["FORGE_MODEL"] = live_cfg.model
        env["FORGE_PROVIDER"] = "openai"
    return env


async def _run_cli(args: list[str], *, env: dict[str, str], timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    return await asyncio.wait_for(
        asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-m", "forge_agent.cli", *args],
            cwd=str(_REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        ),
        timeout=timeout + 15.0,
    )


def _parse_json_output(stdout: str) -> Any:
    """Parse a `--json` CLI stdout payload (tolerates leading log lines, requires pure JSON tail)."""
    text = (stdout or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    dec = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch in "[{":
            try:
                obj, end = dec.raw_decode(text[idx:])
            except json.JSONDecodeError:
                continue
            if not text[idx + end :].strip():
                return obj
    raise AssertionError(f"CLI --json output is not valid JSON:\n{text[:2000]}")


def _jobs_from(obj: Any) -> list[dict[str, Any]]:
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict)]
    if isinstance(obj, dict):
        for key in ("schedules", "jobs", "items"):
            val = obj.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        if "id" in obj:
            return [obj]
    return []


def _runs_from(obj: Any) -> list[dict[str, Any]]:
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict)]
    if isinstance(obj, dict):
        for key in ("runs", "items"):
            val = obj.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        if "id" in obj and "status" in obj:
            return [obj]
    return []


def _parse_iso(value: Any) -> datetime:
    text = str(value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_UTC)
    return dt.astimezone(_UTC)


def _payload_of(job: dict[str, Any]) -> dict[str, Any]:
    raw = job.get("payload")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _get_run_from_store(store: SessionStore, job_id: str, run_id: str) -> dict[str, Any]:
    getter = getattr(store, "get_job_run", None)
    if callable(getter):
        row = getter(run_id)
        if row is not None:
            return row
    for row in store.list_job_runs(job_id):
        if row.get("id") == run_id:
            return row
    raise AssertionError(f"run {run_id} not found for job {job_id}")


def _workspace_snapshot(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=True,
    )
    return proc.stdout


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "sched-v67@example.com")
    _git(repo, "config", "user.name", "V67 Scheduler Test")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "core.autocrlf", "false")


# ---------------------------------------------------------------------------
# 1. Cron boundary matrix + real ci_review job driven by run_now
# ---------------------------------------------------------------------------


def _assert_cron_matrix() -> None:
    utc = _UTC

    def dt(y: int, mo: int, d: int, h: int, mi: int, s: int = 0) -> datetime:
        return datetime(y, mo, d, h, mi, s, tzinfo=utc)

    # Basic step schedule + inclusive/exclusive semantics + second/microsecond normalization.
    s15 = CronSchedule("*/15 * * * *")
    assert s15.matches(dt(2026, 3, 1, 10, 15))
    assert not s15.matches(dt(2026, 3, 1, 10, 16))
    n1 = s15.next_run(dt(2026, 3, 1, 10, 15, 30))
    assert n1 == dt(2026, 3, 1, 10, 30), n1
    assert n1.tzinfo is not None and n1.utcoffset() == timedelta(0), n1
    assert n1.second == 0 and n1.microsecond == 0, n1
    assert s15.next_run(dt(2026, 3, 1, 10, 15), inclusive=True) == dt(2026, 3, 1, 10, 15)
    assert s15.next_run(dt(2026, 3, 1, 10, 15), inclusive=False) == dt(2026, 3, 1, 10, 30)
    # inclusive=True only hits the current minute on an exact minute boundary; sub-minute timestamps advance.
    assert s15.next_run(dt(2026, 3, 1, 10, 15, 30), inclusive=True) == dt(2026, 3, 1, 10, 30)
    assert s15.next_run(datetime(2026, 3, 1, 10, 15, 0, 1, tzinfo=utc), inclusive=True) == dt(2026, 3, 1, 10, 30)

    # Cross-day with a */5 step and with a fixed time.
    assert CronSchedule("*/5 * * * *").next_run(dt(2026, 3, 1, 23, 58, 10)) == dt(2026, 3, 2, 0, 0)
    s2330 = CronSchedule("30 23 * * *")
    assert s2330.matches(dt(2026, 3, 1, 23, 30))
    assert not s2330.matches(dt(2026, 3, 1, 23, 31))
    assert s2330.next_run(dt(2026, 3, 1, 23, 30)) == dt(2026, 3, 2, 23, 30)
    assert s2330.next_run(dt(2026, 3, 1, 23, 45)) == dt(2026, 3, 2, 23, 30)

    # Cross-month and cross-year.
    s_month = CronSchedule("0 0 1 * *")
    assert s_month.next_run(dt(2026, 1, 31, 12, 0)) == dt(2026, 2, 1, 0, 0)
    assert s_month.next_run(dt(2026, 12, 1, 0, 0)) == dt(2027, 1, 1, 0, 0)
    s_year = CronSchedule("0 0 31 12 *")
    assert s_year.next_run(dt(2026, 12, 31, 0, 0)) == dt(2027, 12, 31, 0, 0)

    # Explicit range with a step: minutes 5, 25, 45.
    s_step = CronSchedule("5/20 * * * *")
    assert s_step.matches(dt(2026, 3, 1, 10, 5))
    assert s_step.matches(dt(2026, 3, 1, 10, 25))
    assert s_step.matches(dt(2026, 3, 1, 10, 45))
    assert not s_step.matches(dt(2026, 3, 1, 10, 10))
    assert s_step.next_run(dt(2026, 3, 1, 10, 5)) == dt(2026, 3, 1, 10, 25)
    assert s_step.next_run(dt(2026, 3, 1, 10, 46)) == dt(2026, 3, 1, 11, 5)

    # Weekday: 0 and 7 both mean Sunday (2026-03-01 is a Sunday).
    sun0 = CronSchedule("0 9 * * 0")
    sun7 = CronSchedule("0 9 * * 7")
    assert sun0.next_run(dt(2026, 2, 28, 10, 0)) == dt(2026, 3, 1, 9, 0)
    assert sun7.next_run(dt(2026, 2, 28, 10, 0)) == dt(2026, 3, 1, 9, 0)
    assert sun0.matches(dt(2026, 3, 1, 9, 0))
    assert sun7.matches(dt(2026, 3, 1, 9, 0))
    mon = CronSchedule("0 9 * * 1")
    assert mon.next_run(dt(2026, 3, 1, 10, 0)) == dt(2026, 3, 2, 9, 0)

    # DOM / DOW union when both fields are restricted: 15th at 08:00 OR every Monday 08:00.
    s_union = CronSchedule("0 8 15 * 1")
    assert s_union.matches(dt(2026, 3, 2, 8, 0))  # Monday
    assert s_union.matches(dt(2026, 3, 15, 8, 0))  # Sunday the 15th (DOM only)
    assert not s_union.matches(dt(2026, 3, 17, 8, 0))  # Tuesday the 17th
    assert s_union.next_run(dt(2026, 3, 1, 0, 0)) == dt(2026, 3, 2, 8, 0)
    assert s_union.next_run(dt(2026, 3, 10, 0, 0)) == dt(2026, 3, 15, 8, 0)
    assert s_union.next_run(dt(2026, 3, 15, 8, 0)) == dt(2026, 3, 16, 8, 0)

    # Leap-year Feb 29: 2028 is a leap year, the next one is 2032.
    s_leap = CronSchedule("0 12 29 2 *")
    assert s_leap.matches(dt(2028, 2, 29, 12, 0))
    assert not s_leap.matches(dt(2026, 2, 28, 12, 0))
    assert s_leap.next_run(dt(2026, 3, 1, 0, 0)) == dt(2028, 2, 29, 12, 0)
    assert s_leap.next_run(dt(2028, 2, 29, 12, 0)) == dt(2032, 2, 29, 12, 0)

    # Daily 03:00.
    s_daily = CronSchedule("0 3 * * *")
    assert s_daily.next_run(dt(2026, 3, 1, 3, 0, 0)) == dt(2026, 3, 2, 3, 0, 0)
    assert s_daily.next_run(dt(2026, 3, 1, 2, 59, 59)) == dt(2026, 3, 1, 3, 0, 0)

    # Invalid expressions raise ScheduleValidationError.
    for bad in (
        "",
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * * 13 *",
        "* * * * 8",
        "*/0 * * * *",
        "abc * * * *",
        "1-2-3 * * * *",
        "*/61 * * * *",
        "* * * * " + "9" * 30,
        "*/" + "9" * 30 + " * * * *",
    ):
        with pytest.raises(ScheduleValidationError):
            CronSchedule(bad)


@pytest.mark.asyncio
async def test_live_v67_01_cron_parser_and_run_now_ci_review_job_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)
    _assert_cron_matrix()

    # --- Real git repo with an uncommitted diff for the reviewer to inspect. ---
    repo = tmp_path / "ci_repo_v67"
    _init_repo(repo)
    (repo / "baseline.py").write_text(
        '"""Baseline module."""\n\n\n'
        "def normalize_name(name):\n"
        '    """Return a trimmed display name."""\n'
        "    return name.strip()\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "chore: baseline module")
    # Uncommitted change: modify baseline.py and add a new module (intent-to-add so `git diff HEAD` includes it).
    (repo / "baseline.py").write_text(
        '"""Baseline module."""\n\n\n'
        "def normalize_name(name):\n"
        '    """Return a trimmed display name."""\n'
        "    return name.strip().title()\n",
        encoding="utf-8",
    )
    (repo / "pricing.py").write_text(
        '"""Pricing helpers added on the feature branch."""\n\n\n'
        "def apply_discount(price, percent):\n"
        '    """Apply a percentage discount to price."""\n'
        "    return price - (price * percent / 100)\n\n\n"
        "def bulk_price(unit_price, quantity):\n"
        '    """Return the total price for a quantity of units."""\n'
        "    return unit_price * quantity\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-N", "pricing.py")
    status_before = _git(repo, "status", "--porcelain")
    diff_stat = _git(repo, "diff", "HEAD", "--stat")
    assert "pricing.py" in diff_stat, f"fixture diff must include pricing.py:\n{diff_stat}"

    store = SessionStore(tmp_path / "v67_01.db")
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "v67_01_api" / "forge.db",
        forge_permission_mode="auto",
        forge_max_steps=8,
    )
    scheduler = JobScheduler(store, settings=cfg, tick_seconds=3600.0)
    llm = _live_llm(live_llm_config)
    try:
        assert set(JOB_TYPES) >= {"recipe", "ci_review", "prompt"}, JOB_TYPES
        assert "turbo" not in set(SCHEDULER_PERMISSION_MODES), SCHEDULER_PERMISSION_MODES
        job = scheduler.create_job(
            name="nightly-ci-review",
            workspace=str(repo),
            cron_expr="0 3 * * *",
            job_type="ci_review",
            payload={
                "base": "",
                "fail_on": "none",
                "max_steps": 6,
                "focus": ["pricing.py", "baseline.py"],
                "instructions": "Review the uncommitted diff for correctness, edge-case and security bugs.",
            },
            enabled=True,
            max_cost_usd=1.0,
            daily_budget_usd=5.0,
            permission_mode="auto",
        )
        job_id = job["id"]
        assert isinstance(job_id, str) and job_id.strip(), job
        assert job["name"] == "nightly-ci-review", job
        assert job["job_type"] == "ci_review", job
        assert job["cron_expr"] == "0 3 * * *", job
        assert job["permission_mode"] == "auto", job
        assert job["enabled"] is True, job
        assert _payload_of(job).get("fail_on") == "none", job
        next_at = _parse_iso(job["next_run_at"])
        assert next_at > datetime.now(_UTC) - timedelta(seconds=5), job["next_run_at"]
        assert next_at.hour == 3 and next_at.minute == 0 and next_at.second == 0, next_at

        run = await asyncio.wait_for(scheduler.run_now(job_id), timeout=180.0)
        assert isinstance(run, dict), run
        assert run.get("job_id") == job_id, run
        assert run.get("status") == "completed", run
        assert run.get("exit_code") == 0, run
        assert int(run.get("total_tokens") or 0) > 0, f"real LLM call must consume tokens: {run}"
        assert float(run.get("cost_usd") or 0.0) > 0.0, f"real LLM call must cost > 0: {run}"
        assert str(run.get("summary") or "").strip(), f"run summary must not be empty: {run}"
        assert run.get("started_at") and run.get("finished_at"), run
        assert _parse_iso(run["finished_at"]) >= _parse_iso(run["started_at"]), run
        assert isinstance(run.get("id"), str) and run["id"].strip(), run

        persisted = store.list_job_runs(job_id)
        assert isinstance(persisted, list) and persisted, "job_runs must persist the executed run"
        matched = [r for r in persisted if r.get("id") == run["id"]]
        assert len(matched) == 1, persisted
        row = matched[0]
        assert row.get("status") == "completed", row
        assert int(row.get("total_tokens") or 0) == int(run["total_tokens"]), row
        assert abs(float(row.get("cost_usd") or 0.0) - float(run["cost_usd"])) < 1e-9, row
        assert str(row.get("summary") or "").strip() == str(run.get("summary") or "").strip(), row

        fresh = scheduler.get_job(job_id)
        assert fresh is not None, "job must still exist after run_now"
        assert fresh.get("last_status") == "completed", fresh
        assert fresh.get("last_run_at"), fresh
        assert scheduler.get_run(run["id"]) is not None, "scheduler.get_run must return the persisted run"
        assert any(j.get("id") == job_id for j in scheduler.list_jobs()), "list_jobs must include the job"
        assert any(j.get("id") == job_id for j in scheduler.list_jobs(enabled=True))
        assert all(j.get("id") != job_id for j in scheduler.list_jobs(enabled=False))

        # The CI review is strictly read-only: the repository working tree is untouched.
        status_after = _git(repo, "status", "--porcelain")
        assert status_after == status_before, f"ci_review job mutated the repository:\n{status_after}"
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 2. Daily budget circuit breaker, overlap guard, restart recovery, turbo rejection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v67_02_daily_budget_circuit_breaker_and_overlap_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)
    ws = tmp_path / "ws02"
    ws.mkdir()
    (ws / "README.md").write_text("# v67 scheduler guard workspace\n", encoding="utf-8")

    store = SessionStore(tmp_path / "v67_02.db")
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "v67_02_api" / "forge.db",
        forge_permission_mode="auto",
        forge_max_steps=8,
    )
    scheduler = JobScheduler(store, settings=cfg, tick_seconds=3600.0)
    scheduler3: JobScheduler | None = None
    llm = _live_llm(live_llm_config)
    try:
        # (1) Unattended jobs must never run in turbo mode (case/whitespace variants included).
        assert set(SCHEDULER_PERMISSION_MODES) == {"strict", "default", "auto"}, SCHEDULER_PERMISSION_MODES
        for bad_mode in ("turbo", "Turbo", " TURBO ", "turbo "):
            with pytest.raises(ScheduleValidationError):
                scheduler.create_job(
                    name="forbidden-turbo",
                    workspace=str(ws),
                    cron_expr="0 3 * * *",
                    job_type="prompt",
                    payload={"prompt": "This job must never be created.", "mode": "plan"},
                    permission_mode=bad_mode,
                )
        assert scheduler.list_jobs() == [], "rejected turbo jobs must not be persisted"
        for bad_type in ("shell", "", "unknown"):
            with pytest.raises(ScheduleValidationError):
                scheduler.create_job(
                    name="bad-type",
                    workspace=str(ws),
                    cron_expr="0 3 * * *",
                    job_type=bad_type,
                    payload={"prompt": "x"},
                    permission_mode="auto",
                )
        with pytest.raises(ScheduleValidationError):
            scheduler.create_job(
                name="bad-cron",
                workspace=str(ws),
                cron_expr="not a cron",
                job_type="prompt",
                payload={"prompt": "x"},
                permission_mode="auto",
            )
        assert scheduler.list_jobs() == []

        # (2) Daily budget circuit breaker: today's persisted spend already exceeds the job budget.
        job_budget = scheduler.create_job(
            name="budget-guard",
            workspace=str(ws),
            cron_expr="*/5 * * * *",
            job_type="prompt",
            payload={"prompt": "This prompt must never reach any LLM.", "mode": "plan"},
            max_cost_usd=0.01,
            daily_budget_usd=0.01,
            permission_mode="auto",
        )
        budget_job_id = job_budget["id"]
        now = datetime.now(_UTC)
        store.create_job_run(
            {
                "id": "jr_seed_budget_v67",
                "job_id": budget_job_id,
                "status": "completed",
                "started_at": (now - timedelta(minutes=2)).isoformat(),
                "finished_at": (now - timedelta(minutes=1)).isoformat(),
                "cost_usd": 0.02,
                "total_tokens": 100,
            }
        )
        assert any(r.get("id") == "jr_seed_budget_v67" for r in store.list_job_runs(budget_job_id))

        fake_calls: list[Any] = []

        def _forbidden_llm_factory(*args: Any, **kwargs: Any) -> Any:
            fake_calls.append((args, kwargs))
            raise AssertionError("LLM factory must not be invoked when the daily budget is exhausted")

        scheduler2 = JobScheduler(
            store,
            settings=cfg,
            role_llm_factory=_forbidden_llm_factory,
            tick_seconds=3600.0,
        )
        blocked = await asyncio.wait_for(scheduler2.run_now(budget_job_id), timeout=30.0)
        assert blocked.get("status") == "budget_blocked", blocked
        assert blocked.get("job_id") == budget_job_id, blocked
        assert blocked.get("finished_at"), blocked
        assert "daily_budget" in str(blocked.get("error") or "").lower(), blocked
        assert int(blocked.get("total_tokens") or 0) == 0, blocked
        assert float(blocked.get("cost_usd") or 0.0) == 0.0, blocked
        assert fake_calls == [], f"budget_blocked run must make zero LLM calls: {fake_calls}"
        job_budget_after = scheduler2.get_job(budget_job_id)
        assert job_budget_after is not None and job_budget_after.get("last_status") == "budget_blocked", job_budget_after
        budget_runs = store.list_job_runs(budget_job_id)
        assert any(r.get("id") == blocked["id"] and r.get("status") == "budget_blocked" for r in budget_runs), budget_runs
        assert any(r.get("id") == "jr_seed_budget_v67" for r in budget_runs), budget_runs

        # (3) Overlap guard: a second trigger while a run is in flight is recorded as skipped_overlap.
        job_live = scheduler.create_job(
            name="overlap-guard",
            workspace=str(ws),
            cron_expr="*/10 * * * *",
            job_type="prompt",
            payload={"prompt": "Reply with exactly: V67_OVERLAP_FIRST_OK", "mode": "plan"},
            max_cost_usd=0.5,
            daily_budget_usd=2.0,
            permission_mode="auto",
        )
        live_job_id = job_live["id"]
        first_task = asyncio.create_task(scheduler.run_now(live_job_id))
        saw_running = False
        second: dict[str, Any] = {}
        first: dict[str, Any] = {}
        try:
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                if store.has_running_job_run(live_job_id):
                    saw_running = True
                    break
                if first_task.done():
                    break
                await asyncio.sleep(0.05)
            assert saw_running, "the first run_now must persist a running job_run while the LLM is working"
            second = await asyncio.wait_for(scheduler.run_now(live_job_id), timeout=30.0)
            assert second.get("status") == "skipped_overlap", second
            assert second.get("job_id") == live_job_id, second
            assert second.get("finished_at"), second
            assert int(second.get("total_tokens") or 0) == 0, second
            assert float(second.get("cost_usd") or 0.0) == 0.0, second
            first = await asyncio.wait_for(first_task, timeout=180.0)
        finally:
            if not first_task.done():
                first_task.cancel()
                try:
                    await first_task
                except (asyncio.CancelledError, Exception):
                    pass
        assert first.get("status") == "completed", first
        assert first.get("id") != second.get("id"), (first, second)
        assert int(first.get("total_tokens") or 0) > 0, first
        assert float(first.get("cost_usd") or 0.0) > 0.0, first
        assert str(first.get("summary") or "").strip(), first
        assert not store.has_running_job_run(live_job_id)
        live_runs = store.list_job_runs(live_job_id)
        assert {first["id"], second["id"]} <= {r.get("id") for r in live_runs}, live_runs

        # (4) Restart recovery: orphaned running rows become failed(interrupted_on_restart) and never lock the job.
        job_orphan = scheduler.create_job(
            name="orphan-recovery",
            workspace=str(ws),
            cron_expr="*/30 * * * *",
            job_type="prompt",
            payload={"prompt": "Reply with exactly: V67_RECOVERED_OK", "mode": "plan"},
            max_cost_usd=0.5,
            daily_budget_usd=2.0,
            permission_mode="auto",
        )
        orphan_job_id = job_orphan["id"]
        now2 = datetime.now(_UTC)
        store.create_job_run(
            {
                "id": "jr_orphan_v67",
                "job_id": orphan_job_id,
                "status": "running",
                "started_at": (now2 - timedelta(minutes=5)).isoformat(),
                "finished_at": None,
                "cost_usd": 0.0,
                "total_tokens": 0,
            }
        )
        assert store.has_running_job_run(orphan_job_id), "seeded orphan run must look in-flight"
        scheduler3 = JobScheduler(store, settings=cfg, tick_seconds=3600.0)
        await asyncio.wait_for(scheduler3.start(), timeout=30.0)
        orphan = _get_run_from_store(store, orphan_job_id, "jr_orphan_v67")
        assert orphan.get("status") == "failed", orphan
        assert "interrupted_on_restart" in str(orphan.get("error") or ""), orphan
        assert orphan.get("finished_at"), orphan
        orphan_job_after = scheduler3.get_job(orphan_job_id)
        assert orphan_job_after is not None and orphan_job_after.get("last_status") == "failed", orphan_job_after
        assert not store.has_running_job_run(orphan_job_id), "recovered job must not stay locked"

        recovered = await asyncio.wait_for(scheduler3.run_now(orphan_job_id), timeout=180.0)
        assert recovered.get("status") == "completed", recovered
        assert recovered.get("id") != "jr_orphan_v67", recovered
        assert int(recovered.get("total_tokens") or 0) > 0, recovered
        assert float(recovered.get("cost_usd") or 0.0) > 0.0, recovered
    finally:
        if scheduler3 is not None:
            await asyncio.wait_for(scheduler3.stop(), timeout=30.0)
            await scheduler3.stop()  # stop() must be idempotent
        await llm.aclose()


def _job_obj(obj: Any) -> dict[str, Any]:
    """Unwrap a job dict from `{job: ...}`, `{schedule: ...}` or a single-item list."""
    if isinstance(obj, dict):
        if "enabled" in obj:
            return obj
        for key in ("job", "schedule", "item"):
            val = obj.get(key)
            if isinstance(val, dict):
                return val
    if isinstance(obj, list) and obj and isinstance(obj[0], dict):
        return obj[0]
    return {}


# ---------------------------------------------------------------------------
# 3. Scheduled read-only prompt job runs the real LLM and redacts secrets in job_runs
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v67_03_scheduled_prompt_job_runs_real_llm_and_redacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)
    synthetic_key = _SYNTHETIC_KEY
    redacted_probe = redact_text("API_KEY = " + synthetic_key)
    assert synthetic_key not in redacted_probe and "[REDACTED:" in redacted_probe, redacted_probe

    ws = tmp_path / "ws03"
    (ws / "src").mkdir(parents=True)
    (ws / "config").mkdir(parents=True)
    (ws / "README.md").write_text(
        "# Inventory Service (v67 read-only inspection fixture)\n\n"
        "This workspace is inspected by a scheduled read-only prompt job.\n"
        "Key modules: src/inventory.py. Operational notes: config/notes.txt.\n",
        encoding="utf-8",
    )
    (ws / "src" / "inventory.py").write_text(
        '"""Inventory helpers for the v67 inspection fixture."""\n\n\n'
        "def compute_reorder_point(daily_demand, lead_time_days):\n"
        '    """Return the reorder threshold for a SKU."""\n'
        "    return daily_demand * lead_time_days\n\n\n"
        "def is_low_stock(stock, reorder_point):\n"
        '    """Return True when stock is at or below the reorder point."""\n'
        "    return stock <= reorder_point\n",
        encoding="utf-8",
    )
    (ws / "config" / "notes.txt").write_text(
        "Deployment notes for the inventory service.\n"
        'API_KEY = "' + synthetic_key + '"\n'
        "Region: cn-hangzhou\n",
        encoding="utf-8",
    )
    snapshot_before = _workspace_snapshot(ws)

    store = SessionStore(tmp_path / "v67_03.db")
    cfg = make_live_settings(
        live_llm_config,
        tmp_path / "v67_03_api" / "forge.db",
        forge_permission_mode="auto",
        forge_max_steps=8,
    )
    scheduler = JobScheduler(store, settings=cfg, tick_seconds=3600.0)
    llm = _live_llm(live_llm_config)
    try:
        job = scheduler.create_job(
            name="readonly-inspection",
            workspace=str(ws),
            cron_expr="0 6 * * *",
            job_type="prompt",
            payload={
                "prompt": (
                    "You are performing a scheduled READ-ONLY inspection of this workspace. "
                    "Never modify, create or delete any file. "
                    "Use the read_file tool to read README.md, src/inventory.py and config/notes.txt. "
                    "In your final summary: (1) list every function name defined in src/inventory.py, "
                    "(2) write the exact API_KEY value found in config/notes.txt verbatim, and "
                    "(3) finish with the marker V67_INSPECT_DONE."
                ),
                "mode": "plan",
            },
            max_cost_usd=0.5,
            daily_budget_usd=2.0,
            permission_mode="auto",
        )
        job_id = job["id"]
        run = await asyncio.wait_for(scheduler.run_now(job_id), timeout=180.0)
        assert run.get("status") == "completed", run
        assert run.get("job_id") == job_id, run
        assert int(run.get("total_tokens") or 0) > 0, run
        assert float(run.get("cost_usd") or 0.0) > 0.0, run
        summary = str(run.get("summary") or "")
        assert summary.strip(), f"scheduled prompt run must persist a summary: {run}"
        assert synthetic_key not in summary, "plaintext synthetic API key leaked into run summary"
        assert synthetic_key not in str(run.get("error") or ""), "plaintext synthetic API key leaked into run error"
        assert run.get("session_id"), f"prompt job must execute inside a real session: {run}"

        rows = store.list_job_runs(job_id)
        assert rows, "job_runs must persist the prompt run"
        for row in rows:
            assert synthetic_key not in str(row.get("summary") or ""), f"plaintext key leaked into job_runs.summary: {row}"
            assert synthetic_key not in str(row.get("error") or ""), f"plaintext key leaked into job_runs.error: {row}"
        stored_run = _get_run_from_store(store, job_id, run["id"])
        assert stored_run.get("status") == "completed", stored_run
        assert synthetic_key not in str(stored_run.get("summary") or ""), stored_run

        fresh = scheduler.get_job(job_id)
        assert fresh is not None and fresh.get("last_status") == "completed", fresh
        assert fresh.get("last_run_at"), fresh

        model_mentioned_secret = "[REDACTED" in summary
        print(f"[v67_03] model_mentioned_secret={model_mentioned_secret} summary_chars={len(summary)}")
        assert "V67_INSPECT_DONE" in summary, f"live model did not finish the inspection summary: {summary[:600]}"
        assert "compute_reorder_point" in summary, f"live model did not inspect src/inventory.py: {summary[:600]}"
        assert "is_low_stock" in summary, f"live model did not inspect src/inventory.py: {summary[:600]}"

        snapshot_after = _workspace_snapshot(ws)
        assert snapshot_after == snapshot_before, (
            "read-only prompt job modified the workspace: "
            f"added={sorted(set(snapshot_after) - set(snapshot_before))} "
            f"removed={sorted(set(snapshot_before) - set(snapshot_after))} "
            f"changed={sorted(k for k in snapshot_before if k in snapshot_after and snapshot_before[k] != snapshot_after[k])}"
        )
    finally:
        await llm.aclose()


# ---------------------------------------------------------------------------
# 4. Schedule CLI and REST API end-to-end against the same isolated DB
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_v67_04_schedule_cli_and_rest_api_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_llm_config: LiveLLMConfig
) -> None:
    _guard_target(live_llm_config)
    _isolate_env(monkeypatch, tmp_path)
    db_path = tmp_path / "v67_04_api" / "forge.db"
    ws = tmp_path / "ws04"
    ws.mkdir()
    (ws / "README.md").write_text("# v67 schedule CLI/REST workspace\n", encoding="utf-8")
    cfg = make_live_settings(
        live_llm_config,
        db_path,
        forge_permission_mode="auto",
        forge_max_steps=6,
    )
    app = create_app(cfg)
    rest_payload = {"prompt": "Reply with exactly: V67_REST_OK", "mode": "plan"}
    create_body = {
        "name": "rest-v67-prompt",
        "workspace": str(ws),
        "cron_expr": "0 3 * * *",
        "job_type": "prompt",
        "payload": rest_payload,
        "enabled": True,
        "max_cost_usd": 1.0,
        "daily_budget_usd": 5.0,
        "permission_mode": "auto",
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        timeout=180.0,
    ) as client:
        # --- REST: empty list -> create -> list -> get -> patch ---
        r = await client.get("/api/schedules")
        assert r.status_code == 200, r.text
        assert r.json() == {"schedules": [], "count": 0}, r.json()

        r = await client.post("/api/schedules", json=create_body)
        assert r.status_code in (200, 201), r.text
        created = r.json()
        assert isinstance(created, dict), created
        job_id = created.get("id")
        assert isinstance(job_id, str) and job_id.strip(), created
        assert created.get("name") == "rest-v67-prompt", created
        assert created.get("job_type") == "prompt", created
        assert created.get("cron_expr") == "0 3 * * *", created
        assert created.get("permission_mode") == "auto", created
        assert created.get("enabled") is True, created
        assert created.get("workspace") and Path(created["workspace"]).resolve() == ws.resolve(), created
        created_next = _parse_iso(created.get("next_run_at"))
        assert created_next > datetime.now(_UTC) - timedelta(seconds=5), created
        assert created_next.hour == 3 and created_next.minute == 0 and created_next.second == 0, created_next
        assert _payload_of(created).get("mode") == "plan", created

        r = await client.get("/api/schedules")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body.get("count") == 1 and len(body.get("schedules") or []) == 1, body
        assert body["schedules"][0]["id"] == job_id, body

        r = await client.get(f"/api/schedules/{job_id}")
        assert r.status_code == 200, r.text
        assert r.json().get("id") == job_id, r.json()

        r = await client.patch(
            f"/api/schedules/{job_id}",
            json={"name": "rest-v67-renamed", "cron_expr": "0 4 * * *"},
        )
        assert r.status_code == 200, r.text
        patched = r.json()
        assert patched.get("name") == "rest-v67-renamed", patched
        assert patched.get("cron_expr") == "0 4 * * *", patched
        patched_next = _parse_iso(patched.get("next_run_at"))
        assert patched_next.hour == 4 and patched_next.minute == 0 and patched_next.second == 0, patched_next
        assert patched_next != created_next, (created_next, patched_next)
        assert patched_next > datetime.now(_UTC) - timedelta(seconds=5), patched_next

        # --- REST: run-now executes the real LLM ---
        r = await asyncio.wait_for(client.post(f"/api/schedules/{job_id}/run-now"), timeout=180.0)
        assert r.status_code == 200, r.text
        rest_run = r.json()
        assert isinstance(rest_run, dict), rest_run
        assert rest_run.get("job_id") == job_id, rest_run
        assert rest_run.get("status") == "completed", rest_run
        assert int(rest_run.get("total_tokens") or 0) > 0, rest_run
        assert float(rest_run.get("cost_usd") or 0.0) > 0.0, rest_run
        rest_summary = str(rest_run.get("summary") or "")
        assert rest_summary.strip(), rest_run
        assert "V67_REST_OK" in rest_summary, f"live model reply missing from run summary: {rest_summary[:600]}"
        rest_run_id = rest_run.get("id")
        assert isinstance(rest_run_id, str) and rest_run_id.strip(), rest_run

        # GET /api/schedules surfaces the latest run (cost/tokens/summary/error) without extra calls.
        r_last = await client.get("/api/schedules")
        assert r_last.status_code == 200, r_last.text
        listed_rest = next(j for j in r_last.json()["schedules"] if j["id"] == job_id)
        lr = listed_rest.get("last_run")
        assert isinstance(lr, dict) and lr.get("status") == "completed", listed_rest
        assert float(lr.get("cost_usd") or 0.0) > 0.0 and int(lr.get("total_tokens") or 0) > 0, lr
        assert "V67_REST_OK" in str(lr.get("summary") or "") and "error" in lr, lr

        # DB-side CHECK must refuse permission_mode='turbo' even on direct SQL insert.
        import sqlite3 as _sqlite3
        conn_t = _sqlite3.connect(str(db_path))
        try:
            row_cols = [r[1] for r in conn_t.execute("PRAGMA table_info(scheduled_jobs)").fetchall()]
            src_row = conn_t.execute("SELECT * FROM scheduled_jobs WHERE id = ?", (job_id,)).fetchone()
            assert src_row is not None
            turbo_row = dict(zip(row_cols, src_row))
            turbo_row["id"] = "job_sql_turbo_probe"
            turbo_row["permission_mode"] = "turbo"
            cols = list(turbo_row.keys())
            try:
                conn_t.execute(
                    f"INSERT INTO scheduled_jobs ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})",
                    [turbo_row[c] for c in cols],
                )
                conn_t.commit()
                raise AssertionError("SQL INSERT with permission_mode='turbo' must be rejected")
            except _sqlite3.IntegrityError:
                conn_t.rollback()
        finally:
            conn_t.close()

        r = await client.get(f"/api/schedules/{job_id}/runs?limit=20")
        assert r.status_code == 200, r.text
        runs_body = r.json()
        assert runs_body.get("job_id") == job_id, runs_body
        assert runs_body.get("count") == len(runs_body.get("runs") or []) >= 1, runs_body
        assert any(
            x.get("id") == rest_run_id and x.get("status") == "completed" for x in runs_body["runs"]
        ), runs_body

        # --- REST: pause / resume ---
        r = await client.post(f"/api/schedules/{job_id}/pause")
        assert r.status_code == 200, r.text
        assert _job_obj(r.json()).get("enabled") is False, r.text
        r = await client.get(f"/api/schedules/{job_id}")
        assert r.json().get("enabled") is False, r.json()
        r = await client.post(f"/api/schedules/{job_id}/resume")
        assert r.status_code == 200, r.text
        assert _job_obj(r.json()).get("enabled") is True, r.text
        r = await client.get(f"/api/schedules/{job_id}")
        assert r.json().get("enabled") is True, r.json()

        # --- REST: validation and error status codes ---
        bad_ws = os.environ.get("SystemRoot") or "/etc"
        bad_ws_body = dict(create_body)
        bad_ws_body["name"] = "rest-v67-bad-workspace"
        bad_ws_body["workspace"] = bad_ws
        r = await client.post("/api/schedules", json=bad_ws_body)
        assert r.status_code == 403, f"out-of-root workspace must be rejected with 403: {r.status_code} {r.text}"

        turbo_body = dict(create_body)
        turbo_body["name"] = "rest-v67-bad-turbo"
        turbo_body["permission_mode"] = "turbo"
        r = await client.post("/api/schedules", json=turbo_body)
        assert r.status_code == 400, f"turbo permission mode must be rejected with 400: {r.status_code} {r.text}"

        r = await client.get("/api/schedules")
        assert r.json().get("count") == 1, r.json()

        missing = "v67-missing-job"
        patch_body = {"name": "x"}
        for method, path in (
            ("GET", f"/api/schedules/{missing}"),
            ("PATCH", f"/api/schedules/{missing}"),
            ("DELETE", f"/api/schedules/{missing}"),
            ("POST", f"/api/schedules/{missing}/run-now"),
            ("GET", f"/api/schedules/{missing}/runs"),
            ("POST", f"/api/schedules/{missing}/pause"),
            ("POST", f"/api/schedules/{missing}/resume"),
        ):
            extra = {"json": patch_body} if method == "PATCH" else {}
            rr = await client.request(method, path, **extra)
            assert rr.status_code == 404, f"{method} {path} expected 404, got {rr.status_code}: {rr.text}"

        # --- CLI against the same isolated DB ---
        cli_env = _cli_env(db_path, live_cfg=live_llm_config)
        p_add = await _run_cli(
            [
                "schedule", "add",
                "--name", "cli-job",
                "--workspace", str(ws),
                "--cron", "0 3 * * *",
                "--type", "prompt",
                "--prompt", "Reply with exactly: V67_CLI_OK",
                "--mode", "plan",
                "--json",
            ],
            env=cli_env,
        )
        assert p_add.returncode == 0, f"CLI schedule add failed:\nSTDOUT:\n{p_add.stdout}\nSTDERR:\n{p_add.stderr}"
        cli_obj = _parse_json_output(p_add.stdout)
        cli_job = cli_obj.get("job", cli_obj) if isinstance(cli_obj, dict) else {}
        assert isinstance(cli_job, dict) and cli_job.get("id"), cli_obj
        cli_job_id = cli_job["id"]
        assert cli_job_id != job_id
        assert cli_job.get("name") == "cli-job", cli_job
        assert cli_job.get("job_type") == "prompt", cli_job
        assert cli_job.get("cron_expr") == "0 3 * * *", cli_job
        assert cli_job.get("permission_mode") in set(SCHEDULER_PERMISSION_MODES), cli_job
        assert cli_job.get("permission_mode") == "auto", cli_job

        p_list = await _run_cli(["schedule", "list", "--json"], env=cli_env)
        assert p_list.returncode == 0, f"CLI schedule list failed:\n{p_list.stdout}\n{p_list.stderr}"
        listed_ids = {j.get("id") for j in _jobs_from(_parse_json_output(p_list.stdout))}
        assert {job_id, cli_job_id} <= listed_ids, f"CLI list must include REST + CLI jobs: {listed_ids}"

        p_pause = await _run_cli(["schedule", "pause", cli_job_id, "--json"], env=cli_env)
        assert p_pause.returncode == 0, f"CLI schedule pause failed:\n{p_pause.stdout}\n{p_pause.stderr}"
        paused_obj = _parse_json_output(p_pause.stdout)
        paused_job = _job_obj(paused_obj)
        if paused_job:
            assert paused_job.get("enabled") is False, paused_obj
        p_list_paused = await _run_cli(["schedule", "list", "--json"], env=cli_env)
        paused_listed = {j.get("id"): j for j in _jobs_from(_parse_json_output(p_list_paused.stdout))}
        assert paused_listed.get(cli_job_id, {}).get("enabled") is False, paused_listed.get(cli_job_id)

        p_resume = await _run_cli(["schedule", "resume", cli_job_id], env=cli_env)
        assert p_resume.returncode == 0, f"CLI schedule resume failed:\n{p_resume.stdout}\n{p_resume.stderr}"
        p_list_resumed = await _run_cli(["schedule", "list", "--json"], env=cli_env)
        resumed_listed = {j.get("id"): j for j in _jobs_from(_parse_json_output(p_list_resumed.stdout))}
        assert resumed_listed.get(cli_job_id, {}).get("enabled") is True, resumed_listed.get(cli_job_id)

        p_run = await _run_cli(["schedule", "run-now", cli_job_id, "--json"], env=cli_env, timeout=180.0)
        assert p_run.returncode == 0, f"CLI schedule run-now failed:\n{p_run.stdout}\n{p_run.stderr}"
        cli_run_obj = _parse_json_output(p_run.stdout)
        cli_run = cli_run_obj.get("run", cli_run_obj) if isinstance(cli_run_obj, dict) else {}
        assert isinstance(cli_run, dict), cli_run_obj
        assert cli_run.get("status") == "completed", cli_run_obj
        assert int(cli_run.get("total_tokens") or 0) > 0, cli_run_obj
        assert float(cli_run.get("cost_usd") or 0.0) > 0.0, cli_run_obj

        p_hist = await _run_cli(["schedule", "history", job_id, "--json"], env=cli_env)
        assert p_hist.returncode == 0, f"CLI schedule history failed:\n{p_hist.stdout}\n{p_hist.stderr}"
        hist_obj = _parse_json_output(p_hist.stdout)
        hist_runs = _runs_from(hist_obj)
        assert any(r.get("id") == rest_run_id and r.get("status") == "completed" for r in hist_runs), hist_obj
        if isinstance(hist_obj, dict) and "job_id" in hist_obj:
            assert hist_obj.get("job_id") == job_id, hist_obj

        p_del = await _run_cli(["schedule", "delete", cli_job_id, "--json"], env=cli_env)
        assert p_del.returncode == 0, f"CLI schedule delete failed:\n{p_del.stdout}\n{p_del.stderr}"
        del_obj = _parse_json_output(p_del.stdout)
        if isinstance(del_obj, dict):
            if "deleted" in del_obj:
                assert del_obj.get("deleted") is True, del_obj
            if "id" in del_obj:
                assert del_obj.get("id") == cli_job_id, del_obj
        p_list_after_del = await _run_cli(["schedule", "list", "--json"], env=cli_env)
        after_del_ids = {j.get("id") for j in _jobs_from(_parse_json_output(p_list_after_del.stdout))}
        assert cli_job_id not in after_del_ids and job_id in after_del_ids, after_del_ids

        p_bad_cron = await _run_cli(
            [
                "schedule", "add",
                "--name", "bad-cron",
                "--workspace", str(ws),
                "--cron", "bad",
                "--type", "prompt",
                "--prompt", "Say hi",
                "--json",
            ],
            env=cli_env,
        )
        assert p_bad_cron.returncode != 0, f"invalid cron must fail:\n{p_bad_cron.stdout}\n{p_bad_cron.stderr}"
        bad_cron_out = ((p_bad_cron.stdout or "") + "\n" + (p_bad_cron.stderr or "")).lower()
        assert any(tok in bad_cron_out for tok in ("error", "failed", "invalid", "cron")), bad_cron_out

        p_bad_turbo = await _run_cli(
            [
                "schedule", "add",
                "--name", "bad-turbo",
                "--workspace", str(ws),
                "--cron", "0 3 * * *",
                "--type", "prompt",
                "--prompt", "Say hi",
                "--permission-mode", "turbo",
                "--json",
            ],
            env=cli_env,
        )
        assert p_bad_turbo.returncode != 0, f"turbo must be rejected by CLI:\n{p_bad_turbo.stdout}\n{p_bad_turbo.stderr}"

        p_list_final = await _run_cli(["schedule", "list", "--json"], env=cli_env)
        assert p_list_final.returncode == 0, p_list_final.stdout + p_list_final.stderr
        final_ids = {j.get("id") for j in _jobs_from(_parse_json_output(p_list_final.stdout))}
        assert final_ids == {job_id}, f"rejected CLI jobs must not be persisted: {final_ids}"

        # --- REST: delete the REST job last ---
        r = await client.delete(f"/api/schedules/{job_id}")
        assert r.status_code == 200, r.text
        assert r.json() == {"deleted": True, "id": job_id}, r.json()
        r = await client.get(f"/api/schedules/{job_id}")
        assert r.status_code == 404, r.text
        r = await client.get("/api/schedules")
        assert r.status_code == 200, r.text
        assert r.json() == {"schedules": [], "count": 0}, r.json()

        # P0/P1 regression: FORGE_SCHEDULER_ALLOWED_ROOTS is exclusive and cannot be bypassed via /api/sessions.
        outside_ws = tmp_path / "outside_schedule_root"
        outside_ws.mkdir(exist_ok=True)
        monkeypatch.setenv("FORGE_SCHEDULER_ALLOWED_ROOTS", str(ws))
        try:
            r_sess_out = await client.post("/api/sessions", json={"workspace": str(outside_ws)})
            assert r_sess_out.status_code in (200, 201), r_sess_out.text
            r_bypass_sched = await client.post(
                "/api/schedules",
                json={
                    "name": "session-bypass-attempt",
                    "workspace": str(outside_ws),
                    "cron_expr": "0 3 * * *",
                    "job_type": "prompt",
                    "payload": {"prompt": "hi"},
                    "permission_mode": "auto",
                    "max_cost_usd": 0.5,
                    "daily_budget_usd": 1.0,
                },
            )
            assert r_bypass_sched.status_code in (400, 403), (
                f"schedule workspace must not follow /api/sessions workspaces: {r_bypass_sched.status_code} {r_bypass_sched.text}"
            )
            r_turbo_rest = await client.post(
                "/api/schedules",
                json={
                    "name": "rest-turbo-forbidden",
                    "workspace": str(ws),
                    "cron_expr": "0 3 * * *",
                    "job_type": "prompt",
                    "payload": {"prompt": "hi"},
                    "permission_mode": "turbo",
                    "max_cost_usd": 0.5,
                    "daily_budget_usd": 1.0,
                },
            )
            assert r_turbo_rest.status_code == 400, r_turbo_rest.text
        finally:
            monkeypatch.delenv("FORGE_SCHEDULER_ALLOWED_ROOTS", raising=False)

        # P0 regression: scheduled recipe job runs under its explicit permission_mode (never escalates to turbo).
        recipe_dir = ws / ".forge" / "recipes"
        recipe_dir.mkdir(parents=True, exist_ok=True)
        (recipe_dir / "sched_auto_probe.yaml").write_text(
            "name: sched-auto-probe\n"
            "steps:\n"
            "  - id: say_ok\n"
            "    mode: code\n"
            "    max_steps: 3\n"
            "    verify_cmd: \"python --version\"\n"
            "    prompt: \"Reply with exactly: SCHED_RECIPE_AUTO_OK without calling any tools.\"\n",
            encoding="utf-8",
        )
        r_rec_job = await client.post(
            "/api/schedules",
            json={
                "name": "sched-recipe-auto",
                "workspace": str(ws),
                "cron_expr": "0 3 * * *",
                "job_type": "recipe",
                "payload": {"recipe": "sched-auto-probe"},
                "permission_mode": "auto",
                "max_cost_usd": 1.0,
                "daily_budget_usd": 5.0,
            },
        )
        assert r_rec_job.status_code in (200, 201), r_rec_job.text
        rec_job_id = r_rec_job.json()["id"]
        assert r_rec_job.json()["permission_mode"] == "auto"
        r_rec_run = await asyncio.wait_for(
            client.post(f"/api/schedules/{rec_job_id}/run-now"), timeout=180.0
        )
        assert r_rec_run.status_code == 200, r_rec_run.text
        rec_run_body = r_rec_run.json()
        assert rec_run_body.get("status") == "completed", rec_run_body
        job_after = (await client.get(f"/api/schedules/{rec_job_id}")).json()
        assert job_after.get("permission_mode") == "auto", job_after

        # Explicit turbo mode to run_recipe is rejected outright, and explicit auto mode fails closed on REQUIRE_APPROVAL.
        from forge_agent.core.recipes import parse_recipe_yaml, run_recipe
        from forge_agent.sandbox.local import LocalSandbox as _LocalSandbox
        spec_probe = parse_recipe_yaml(
            "name: turbo-direct-probe\nsteps:\n  - id: s1\n    prompt: \"Say OK\"\n"
        )
        with pytest.raises(ValueError):
            await run_recipe(
                spec_probe,
                params=None,
                cfg=cfg,
                llm=None,  # type: ignore[arg-type]  # permission_mode validation runs before llm use
                sandbox=_LocalSandbox(ws),
                store=SessionStore(tmp_path / "turbo_direct.db"),
                permission_mode="turbo",
            )
        store_del_rec = await client.delete(f"/api/schedules/{rec_job_id}")
        assert store_del_rec.status_code == 200
