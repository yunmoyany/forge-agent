#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ForgeAgent v0.67.0 persistent scheduler security and reliability verification.

Standalone, deterministic, fully offline harness for the v0.67.0 persistent cron
scheduler / background job engine.  It never calls a real LLM, never touches the
network, never runs live tests and never writes into the repository: every
database, workspace and CLI working directory lives under a fresh temporary
directory that is removed at the end.

Exit codes:
  0  all checks passed (observations allowed unless --strict-p3 is given)
  1  at least one FAIL, or --strict-p3 with at least one observation
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
TMP_ROOT = Path(tempfile.mkdtemp(prefix="forge-v67-security-"))
DATA_DIR = TMP_ROOT / "data"
WS = TMP_ROOT / "ws"
CLI_CWD = TMP_ROOT / "cli_cwd"
RUN_CWD = TMP_ROOT / "run_cwd"
CLI_DB = DATA_DIR / "cli.db"

# Fixed wall clock used by every deterministic scheduler instance.
T0 = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)

VERBOSE = False
RESULTS: list[tuple[str, str, bool, str]] = []
OBSERVATIONS: list[str] = []
SKIPPED: list[tuple[str, str, str]] = []

# Synthetic credentials are assembled at runtime and never written verbatim.
SECRET_SK = "sk-" + "proj-" + "V67synth" + "AbCdEfGhIjKlMnOpQrStUvWx"
SECRET_GHP = "ghp_" + "V67SynthA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
SECRET_BEARER = "Bearer " + "eyJvNjciOiJIUzI1NiJ9" + ".V67SyntheticBearerToken"
SECRET_AWS = "AKIA" + "V67SYN" + "A1B2C3D4E5"
SECRETS = (SECRET_SK, SECRET_GHP, SECRET_BEARER, SECRET_AWS)


def _prepare_environment() -> None:
    for directory in (DATA_DIR, WS / ".forge" / "recipes", CLI_CWD, RUN_CWD):
        directory.mkdir(parents=True, exist_ok=True)
    for key in (
        "OPENAI_API_KEY",
        "FORGE_API_KEY",
        "FORGE_API_TOKEN",
        "FORGE_FALLBACK_API_KEY",
        "DEEPSEEK_API_KEY",
        "FORGE_DB_PATH",
        "FORGE_ENABLE_SCHEDULER",
        "FORGE_SCHEDULER_ALLOWED_ROOTS",
    ):
        os.environ.pop(key, None)
    os.environ["FORGE_DATA_DIR"] = str(DATA_DIR)
    os.environ["FORGE_PLUGIN_DATA_DIR"] = str(DATA_DIR)
    os.environ["NO_COLOR"] = "1"
    os.environ["TERM"] = "dumb"
    os.chdir(RUN_CWD)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))


_prepare_environment()

import forge_agent  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from forge_agent.api.server import create_app  # noqa: E402
from forge_agent.config import Settings  # noqa: E402
from forge_agent.core.recipes import RecipeRegistry  # noqa: E402
from forge_agent.core.redaction import redact_text  # noqa: E402
from forge_agent.core.scheduler import (  # noqa: E402
    CronSchedule,
    JobNotFoundError,
    JobRunOutcome,
    JobScheduler,
    ScheduleValidationError,
)
from forge_agent.storage.store import SessionStore  # noqa: E402

(WS / ".forge" / "recipes" / "v67-demo.yaml").write_text(
    "name: v67-demo\n"
    "description: synthetic demo recipe for scheduler verification\n"
    "steps:\n"
    "  - prompt: Report the workspace status.\n",
    encoding="utf-8",
)


# ---------------------------------------------------------------------------
# Result recording helpers
# ---------------------------------------------------------------------------


def expect(condition: Any, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def expect_raises(exc_type: type[BaseException], fn: Callable[[], Any], label: str) -> None:
    try:
        fn()
    except exc_type:
        return
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(
            f"{label}: raised {type(exc).__name__} instead of {exc_type.__name__}: {exc}"
        ) from exc
    raise AssertionError(f"{label}: did not raise {exc_type.__name__}")


def record(name: str, ok: bool, detail: str, group: str) -> None:
    RESULTS.append((group, name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    if VERBOSE or not ok:
        print(f"[{tag}] {group} :: {name} -- {detail}", flush=True)
    else:
        print(f"[{tag}] {group} :: {name}", flush=True)


def skip(name: str, group: str, reason: str) -> None:
    SKIPPED.append((group, name, reason))
    print(f"[SKIP] {group} :: {name} -- {reason}", flush=True)


def observe(name: str, detail: str) -> None:
    OBSERVATIONS.append(f"{name}: {detail}")
    print(f"[OBSERVE] {name} -- {detail}", flush=True)


def run_check(name: str, group: str, fn: Callable[[], str]) -> None:
    try:
        detail = fn() or "ok"
    except Exception as exc:  # noqa: BLE001
        detail = f"{type(exc).__name__}: {exc}"
        record(name, False, detail, group)
        if VERBOSE:
            print(traceback.format_exc(limit=6), flush=True)
        return
    record(name, True, detail, group)


def expect_no_secret(text: str, label: str) -> None:
    for secret in SECRETS:
        expect(secret not in text, f"{label} leaks synthetic secret prefix {secret[:7]}...")


# ---------------------------------------------------------------------------
# Async / scheduler helpers
# ---------------------------------------------------------------------------


def _scheduler_leftover_tasks() -> list[str]:
    current = asyncio.current_task()
    leftovers: list[str] = []
    for task in asyncio.all_tasks():
        if task is current or task.done():
            continue
        task_name = task.get_name()
        if task_name.startswith("forge-scheduler") or task_name.startswith("forge-scheduled-job-"):
            leftovers.append(task_name)
    return leftovers


def run_async_check(coro: Any) -> str:
    async def wrapper() -> str:
        result = await coro
        leftovers = _scheduler_leftover_tasks()
        expect(not leftovers, f"leftover scheduler tasks after check: {leftovers}")
        return result

    return asyncio.run(wrapper())


def make_scheduler(store: SessionStore, **kwargs: Any) -> JobScheduler:
    kwargs.setdefault("now_fn", lambda: T0)
    kwargs.setdefault("tick_seconds", 0.05)
    return JobScheduler(store, **kwargs)


def install_stub(scheduler: JobScheduler, handler: Callable[..., Any]) -> list[dict[str, str]]:
    calls: list[dict[str, str]] = []

    async def fake_execute(job: dict[str, Any], run_id: str) -> JobRunOutcome:
        calls.append({"job_id": str(job["id"]), "run_id": run_id})
        return await handler(job, run_id, len(calls))

    scheduler._execute_job = fake_execute  # type: ignore[method-assign]
    return calls


def seed_run(
    store: SessionStore,
    job_id: str,
    *,
    cost: float = 0.0,
    started_at: datetime | str | None = None,
    status: str = "completed",
    run_id: str | None = None,
    summary: str = "seed run",
    error: str = "",
    total_tokens: int = 1,
) -> str:
    when = started_at if started_at is not None else T0
    when_iso = when.isoformat() if isinstance(when, datetime) else str(when)
    rid = run_id or ("seed_" + uuid.uuid4().hex[:12])
    store.create_job_run(
        {
            "id": rid,
            "job_id": job_id,
            "status": status,
            "started_at": when_iso,
            "finished_at": None if status == "running" else when_iso,
            "session_id": None,
            "exit_code": 0 if status == "completed" else None,
            "total_tokens": total_tokens if status == "completed" else 0,
            "cost_usd": float(cost),
            "summary": summary,
            "error": error,
        }
    )
    return rid


def raw_job_runs(db_path: Path, job_id: str) -> list[tuple[Any, ...]]:
    with sqlite3.connect(str(db_path)) as conn:
        return list(
            conn.execute(
                "SELECT id, status, finished_at, total_tokens, cost_usd, summary, error "
                "FROM job_runs WHERE job_id = ? ORDER BY started_at ASC, rowid ASC",
                (job_id,),
            ).fetchall()
        )


def extract_source(text: str, start_marker: str, end_markers: tuple[str, ...]) -> str:
    start = text.find(start_marker)
    expect(start >= 0, f"source marker not found: {start_marker!r}")
    rest = text[start + len(start_marker):]
    ends = [rest.find(marker) for marker in end_markers if rest.find(marker) >= 0]
    end = min(ends) if ends else len(rest)
    return start_marker + rest[:end]


# ---------------------------------------------------------------------------
# 1. Cron correctness and input robustness
# ---------------------------------------------------------------------------


def check_cron_valid_boundaries() -> str:
    utc = timezone.utc

    def nxt(expr: str, after: datetime) -> datetime:
        return CronSchedule(expr).next_run(after)

    expect(
        nxt("0 0 * * *", datetime(2026, 12, 30, 23, 59, tzinfo=utc)) == datetime(2026, 12, 31, 0, 0, tzinfo=utc),
        "day rollover 23:59 -> next day 00:00",
    )
    expect(
        nxt("0 0 1 * *", datetime(2026, 1, 31, 23, 59, tzinfo=utc)) == datetime(2026, 2, 1, 0, 0, tzinfo=utc),
        "month rollover Jan 31 -> Feb 1",
    )
    expect(
        nxt("0 0 1 1 *", datetime(2026, 12, 31, 23, 59, tzinfo=utc)) == datetime(2027, 1, 1, 0, 0, tzinfo=utc),
        "year rollover Dec 31 -> Jan 1",
    )
    expect(CronSchedule("*/15 * * * *").minutes == (0, 15, 30, 45), "*/15 minutes")
    expect(CronSchedule("5-20/5 * * * *").minutes == (5, 10, 15, 20), "5-20/5 minutes")
    expect(
        CronSchedule("10/7 * * * *").minutes == (10, 17, 24, 31, 38, 45, 52, 59),
        "10/7 minutes",
    )
    sun0 = CronSchedule("0 0 * * 0")
    sun7 = CronSchedule("0 0 * * 7")
    expect(sun0.dow == (0,) and sun7.dow == (0,), "dow 0 and 7 both normalize to Sunday (0)")
    expect(sun0.matches(datetime(2024, 1, 7, 0, 0, tzinfo=utc)), "Sunday matches dow 0")
    expect(sun7.matches(datetime(2024, 1, 7, 0, 0, tzinfo=utc)), "Sunday matches dow 7")
    expect(not sun0.matches(datetime(2024, 1, 8, 0, 0, tzinfo=utc)), "Monday does not match Sunday")
    expect(
        CronSchedule("0 0 * * 0,7").dow == (0,),
        "dow 0,7 deduplicates to (0,)",
    )
    expect(
        nxt("0 0 29 2 *", datetime(2023, 1, 1, tzinfo=utc)) == datetime(2024, 2, 29, 0, 0, tzinfo=utc),
        "Feb 29 from 2023 -> 2024-02-29",
    )
    expect(
        nxt("0 0 29 2 *", datetime(2097, 1, 1, tzinfo=utc)) == datetime(2104, 2, 29, 0, 0, tzinfo=utc),
        "Feb 29 skips non-leap century year 2100 -> 2104-02-29",
    )
    expect_raises(
        ScheduleValidationError,
        lambda: nxt("0 0 31 4 *", datetime(2023, 1, 1, tzinfo=utc)),
        "April 31 is unreachable",
    )
    union = CronSchedule("0 0 1 * 1")
    expect(union.matches(datetime(2027, 1, 1, 0, 0, tzinfo=utc)), "union: day-of-month 1st matches")
    expect(union.matches(datetime(2027, 1, 4, 0, 0, tzinfo=utc)), "union: Monday matches")
    expect(not union.matches(datetime(2027, 1, 5, 0, 0, tzinfo=utc)), "union: Tuesday the 5th does not match")
    expect(
        nxt("0 0 1 * 1", datetime(2027, 1, 1, 0, 0, tzinfo=utc)) == datetime(2027, 1, 4, 0, 0, tzinfo=utc),
        "union: next run after 2027-01-01 is Monday 2027-01-04",
    )
    expect(CronSchedule("0 0 1 JAN *").months == (1,), "month name JAN -> 1")
    expect(CronSchedule("0 0 * * MON-FRI").dow == (1, 2, 3, 4, 5), "dow range MON-FRI -> 1..5")
    return "day/month/year rollover, steps, dow 0/7, leap day + century skip, unreachable date, DOM+DOW union, names"


def check_cron_matches_semantics() -> str:
    utc = timezone.utc
    c = CronSchedule("30 14 * * *")
    expect(c.matches(datetime(2026, 12, 30, 14, 30, tzinfo=utc)), "exact UTC minute matches")
    expect(not c.matches(datetime(2026, 12, 30, 14, 29, tzinfo=utc)), "minute 29 does not match")
    expect(not c.matches(datetime(2026, 12, 30, 15, 30, tzinfo=utc)), "hour 15 does not match")
    plus8 = timezone(timedelta(hours=8))
    expect(
        c.matches(datetime(2026, 12, 30, 22, 30, tzinfo=plus8)),
        "timezone-aware +08:00 22:30 converts to 14:30 UTC",
    )
    expect(c.matches(datetime(2026, 12, 30, 14, 30)), "naive datetime is treated as UTC")
    q = CronSchedule("*/15 * * * *")
    for minute in (0, 15, 30, 45):
        expect(q.matches(datetime(2026, 12, 30, 9, minute, tzinfo=utc)), f"*/15 matches minute {minute}")
    expect(not q.matches(datetime(2026, 12, 30, 9, 7, tzinfo=utc)), "*/15 does not match minute 7")
    dow_only = CronSchedule("0 0 * * 1")
    expect(dow_only.matches(datetime(2027, 1, 4, 0, 0, tzinfo=utc)), "DOW-only Monday matches")
    expect(not dow_only.matches(datetime(2027, 1, 1, 0, 0, tzinfo=utc)), "DOW-only ignores day-of-month 1st")
    dom_only = CronSchedule("0 0 1 * *")
    expect(dom_only.matches(datetime(2027, 1, 1, 0, 0, tzinfo=utc)), "DOM-only matches the 1st of the month")
    expect(dom_only.matches(datetime(2027, 2, 1, 0, 0, tzinfo=utc)), "DOM-only matches the 1st even on a Monday")
    expect(not dom_only.matches(datetime(2027, 1, 4, 0, 0, tzinfo=utc)), "DOM-only ignores a Monday that is not the 1st")
    exact = datetime(2026, 12, 30, 10, 0, tzinfo=utc)
    c10 = CronSchedule("0 10 * * *")
    expect(c10.next_run(exact) == datetime(2026, 12, 31, 10, 0, tzinfo=utc), "exclusive next_run advances past exact hit")
    expect(c10.next_run(exact, inclusive=True) == exact, "inclusive next_run returns exact hit")
    return "minute/hour/UTC conversion, naive-as-UTC, steps, DOM/DOW single-field semantics, exclusive vs inclusive"


def check_cron_inclusive_subminute() -> str:
    utc = timezone.utc
    c = CronSchedule("0 10 * * *")
    sub = datetime(2026, 12, 30, 10, 0, 30, tzinfo=utc)
    nxt = c.next_run(sub, inclusive=True)
    if nxt < sub:
        observe(
            "cron.inclusive_true_subminute",
            "next_run(2026-12-30T10:00:30Z, inclusive=True) returned 2026-12-30T10:00:00Z, "
            "30s earlier than 'after' (scheduler.py:244 truncates seconds before the inclusive check). "
            "Non-blocking P3: inclusive should only hit the current minute when second==0 and microsecond==0.",
        )
        return "inclusive exact hit ok; sub-minute inclusive returns truncated minute (recorded as observation)"
    expect(nxt == datetime(2026, 12, 31, 10, 0, tzinfo=utc), f"unexpected inclusive sub-minute result: {nxt.isoformat()}")
    return "inclusive semantics ok including sub-minute boundary"


def check_cron_invalid_matrix() -> str:
    cases: list[tuple[str, Any]] = [
        ("4 fields", "* * * *"),
        ("6 fields", "* * * * * *"),
        ("empty string", ""),
        ("whitespace only", "   "),
        ("minute 60", "60 * * * *"),
        ("minute -1", "-1 * * * *"),
        ("hour 24", "0 24 * * *"),
        ("dom 0", "0 0 0 * *"),
        ("dom 32", "0 0 32 * *"),
        ("month 0", "0 0 * 0 *"),
        ("month 13", "0 0 * 13 *"),
        ("dow 8", "0 0 * * 8"),
        ("step 0", "*/0 * * * *"),
        ("step -1", "*/-1 * * * *"),
        ("step abc", "*/abc * * * *"),
        ("reverse range", "10-5 * * * *"),
        ("reverse dow range", "0 0 * * 7-1"),
        ("range step 0", "1-5/0 * * * *"),
        ("star slash star", "*/* * * * *"),
        ("double slash", "*/2/3 * * * *"),
        ("double dash", "1-2-3 * * * *"),
        ("empty list item", "1,,2 * * * *"),
        ("@daily macro", "@daily"),
        ("name in minute", "MON * * * *"),
        ("invalid dow name", "0 0 * * FUNDAY"),
        ("name in dom", "0 0 MON * *"),
        ("invalid month name", "0 0 * FOO *"),
        ("non-string None", None),
        ("non-string int", 123),
        ("non-string list", ["* * * * *"]),
        ("garbage 5000 chars", "a" * 5000),
        ("oversize step 3000 digits", "*/" + "9" * 3000 + " * * * *"),
        ("oversize step 5000 digits", "*/" + "9" * 5000 + " * * * *"),
        ("oversize value 5000 digits", "1" + "0" * 5000 + " * * * *"),
        ("oversize range 5000 digits", "1-" + "9" * 5000 + " * * * *"),
        ("slash only", "/ * * * *"),
        ("trailing comma", "1, * * * *"),
    ]
    bad: list[str] = []
    for label, expr in cases:
        try:
            CronSchedule(expr)
            bad.append(f"{label}: accepted")
        except ScheduleValidationError:
            pass
        except Exception as exc:  # noqa: BLE001
            bad.append(f"{label}: {type(exc).__name__} instead of ScheduleValidationError")
    expect(not bad, "; ".join(bad))
    expect(CronSchedule("  0   0  *  *  * ").expr == "0 0 * * *", "whitespace canonicalization")
    return f"{len(cases)} invalid cron inputs rejected with ScheduleValidationError; whitespace canonicalized"


# ---------------------------------------------------------------------------
# 2. Permission mode / turbo rejection / ci_review read-only
# ---------------------------------------------------------------------------

_TURBO_VARIANTS = ("turbo", "Turbo", " TURBO ", "TuRbO", "\tTuRbO\n")
_JOB_PAYLOADS: dict[str, dict[str, Any]] = {
    "prompt": {"prompt": "scheduled verification prompt"},
    "recipe": {"recipe": "v67-demo"},
    "ci_review": {"fail_on": "high", "max_steps": 2},
}


def check_permission_turbo_matrix() -> str:
    store = SessionStore(DATA_DIR / "permission.db")
    sched = make_scheduler(store)
    created = 0
    updated = 0
    for job_type, payload in _JOB_PAYLOADS.items():
        job = sched.create_job(f"turbo-base-{job_type}", WS, "*/15 * * * *", job_type, payload, permission_mode="default")
        expect(job["permission_mode"] == "default", f"{job_type}: default mode not stored")
        for variant in _TURBO_VARIANTS:
            expect_raises(
                ScheduleValidationError,
                lambda v=variant, jt=job_type, p=payload: sched.create_job(
                    f"turbo-create-{jt}", WS, "*/15 * * * *", jt, p, permission_mode=v
                ),
                f"create_job {job_type} permission_mode={variant!r}",
            )
            created += 1
            expect_raises(
                ScheduleValidationError,
                lambda v=variant, jid=job["id"]: sched.update_job(jid, permission_mode=v),
                f"update_job {job_type} permission_mode={variant!r}",
            )
            updated += 1
            expect(
                sched.get_job(job["id"])["permission_mode"] == "default",
                f"{job_type}: permission_mode changed after rejected update {variant!r}",
            )
    accepted = 0
    for job_type, payload in _JOB_PAYLOADS.items():
        for mode in ("strict", "default", "auto"):
            job = sched.create_job(f"ok-{job_type}-{mode}", WS, "*/15 * * * *", job_type, payload, permission_mode=mode)
            expect(job["permission_mode"] == mode, f"create_job {job_type} mode {mode}")
            accepted += 1
        job = sched.create_job(f"norm-{job_type}", WS, "*/15 * * * *", job_type, payload, permission_mode=" AUTO ")
        expect(job["permission_mode"] == "auto", f"{job_type}: ' AUTO ' not normalized to auto")
        job = sched.update_job(job["id"], permission_mode=" Strict ")
        expect(job["permission_mode"] == "strict", f"{job_type}: ' Strict ' not normalized to strict")
        job = sched.update_job(job["id"], permission_mode="default")
        expect(job["permission_mode"] == "default", f"{job_type}: update to default failed")
        accepted += 3
    default_job = sched.create_job("default-mode", WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
    expect(default_job["permission_mode"] == "auto", "default permission_mode is auto")
    return (
        f"{created} turbo create rejections + {updated} turbo update rejections across 3 job types; "
        f"{accepted} strict/default/auto acceptances (normalized)"
    )


def check_permission_ci_review_readonly_static() -> str:
    sched_src = (REPO_ROOT / "forge_agent" / "core" / "scheduler.py").read_text(encoding="utf-8")
    ci_src = (REPO_ROOT / "forge_agent" / "core" / "ci_gate.py").read_text(encoding="utf-8")
    rev_src = (REPO_ROOT / "forge_agent" / "core" / "reviewer.py").read_text(encoding="utf-8")

    exec_ci = extract_source(
        sched_src,
        "    async def _execute_ci_review(",
        ("    async def _execute_recipe(", "    async def _execute_prompt("),
    )
    expect("run_ci_review(" in exec_ci, "_execute_ci_review does not call run_ci_review")
    for forbidden in ("permission_mode", "auto_approve", "allow_write", "write_access", "sandbox="):
        expect(forbidden not in exec_ci, f"_execute_ci_review mentions {forbidden!r}")

    ci_func = extract_source(ci_src, "async def run_ci_review(", ("\n\n\n",))
    ci_sig = ci_func.split(") -> CIGateOutcome:", 1)[0]
    expect("permission_mode" not in ci_sig and "auto_approve" not in ci_sig, "run_ci_review signature exposes write/permission params")
    expect("ReviewerSubagent(" in ci_func, "run_ci_review does not construct ReviewerSubagent")
    reviewer_call = ci_func.split("ReviewerSubagent(", 1)[1].split(")", 1)[0]
    expect("permission_mode" not in reviewer_call and "auto_approve" not in reviewer_call, "ReviewerSubagent call passes permission/write params")

    rev_cls = extract_source(
        rev_src,
        "class ReviewerSubagent:",
        ("\n    @staticmethod\n    def _build_readonly_tools",),
    )
    expect("self.tools = self._build_readonly_tools()" in rev_cls, "ReviewerSubagent does not use _build_readonly_tools")
    expect("read_only_tools=set(self.tools.read_only_names())" in rev_cls, "ReviewerSubagent read_only_tools not derived from tool registry")
    expect("plan_only=True" in rev_cls, "ReviewerSubagent policy does not set plan_only=True")

    ro_body = extract_source(
        rev_src,
        "    def _build_readonly_tools() -> ToolRegistry:",
        ("\n    async def review(",),
    )
    match = re.search(r"for name in \(([^)]*)\)", ro_body)
    expect(match is not None, "_build_readonly_tools whitelist not found")
    names = set(re.findall(r'"([a-z_]+)"', match.group(1)))
    expected_names = {"read_file", "grep_search", "glob_files", "code_symbols", "git_inspect", "repo_map"}
    expect(names == expected_names, f"readonly whitelist mismatch: {sorted(names)}")
    for write_tool in ("write_file", "edit_file", "bash", "run_command", "shell", "apply_patch"):
        expect(write_tool not in names, f"write tool {write_tool!r} present in readonly whitelist")

    from forge_agent.tools.builtin import build_default_registry

    full_registry = build_default_registry()
    for tool_name in sorted(expected_names):
        tool = full_registry.get(tool_name)
        expect(tool is not None, f"builtin tool {tool_name!r} missing from default registry")
        expect(bool(getattr(tool, "read_only", False)), f"builtin tool {tool_name!r} is not marked read_only=True")

    return (
        "_execute_ci_review has no permission/write params; run_ci_review signature + ReviewerSubagent call are read-only; "
        "ReviewerSubagent uses plan_only=True + read_only_tools; 6 whitelisted builtin tools all read_only=True"
    )


# ---------------------------------------------------------------------------
# 3. Daily / single-run budget circuit breakers
# ---------------------------------------------------------------------------


async def _check_budget_matrix() -> str:
    store = SessionStore(DATA_DIR / "budget.db")
    sched = make_scheduler(store)

    async def completed(job: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=7, cost_usd=0.0, summary="ok")

    calls = install_stub(sched, completed)
    job = sched.create_job("budget-main", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, daily_budget_usd=1.0, max_cost_usd=0.25)

    seed_run(store, job["id"], cost=0.99, started_at=T0.replace(minute=1))
    below = await sched.run_now(job["id"])
    expect(below["status"] == "completed", f"below budget (0.99/1.0) was blocked: {below['status']}")
    expect(len(calls) == 1, f"below budget executed {len(calls)} times instead of 1")
    expect(below["finished_at"], "below-budget run lacks finished_at")

    seed_run(store, job["id"], cost=0.01, started_at=T0.replace(minute=2))
    exact = await sched.run_now(job["id"])
    expect(exact["status"] == "budget_blocked", f"exact budget (1.0/1.0) status={exact['status']}")
    expect(bool(exact["finished_at"]), "budget_blocked run lacks finished_at")
    expect("daily_budget" in str(exact["error"]), f"budget_blocked error={exact['error']!r}")
    expect(exact["total_tokens"] == 0, f"budget_blocked total_tokens={exact['total_tokens']}")
    expect(float(exact["cost_usd"]) == 0.0, f"budget_blocked cost_usd={exact['cost_usd']}")
    expect(len(calls) == 1, f"budget_blocked still executed _execute_job ({len(calls)} calls)")
    persisted = store.get_job_run(exact["id"])
    expect(persisted is not None and persisted["status"] == "budget_blocked", "budget_blocked run not persisted")
    expect(sched.get_job(job["id"])["last_status"] == "budget_blocked", "job.last_status after block")

    over_job = sched.create_job("budget-over", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, daily_budget_usd=1.0)
    seed_run(store, over_job["id"], cost=1.5, started_at=T0.replace(minute=3))
    over = await sched.run_now(over_job["id"])
    expect(over["status"] == "budget_blocked", f"over budget (1.5/1.0) status={over['status']}")
    expect(len(calls) == 1, "over-budget job executed _execute_job")
    expect(sched.get_job(over_job["id"])["last_status"] == "budget_blocked", "over-budget job.last_status")

    y_job = sched.create_job("budget-yesterday", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, daily_budget_usd=1.0)
    yesterday = T0 - timedelta(days=1)
    seed_run(store, y_job["id"], cost=5.0, started_at=yesterday.replace(hour=23, minute=59, second=59))
    y_run = await sched.run_now(y_job["id"])
    expect(y_run["status"] == "completed", f"yesterday cost was counted today: {y_run['status']}")
    expect(len(calls) == 2, f"yesterday-cost job executed {len(calls) - 1} times instead of 1")

    other = sched.create_job("budget-other", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, daily_budget_usd=1.0)
    seed_run(store, other["id"], cost=5.0, started_at=T0.replace(minute=4))
    fresh = sched.create_job("budget-fresh", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, daily_budget_usd=1.0)
    fresh_run = await sched.run_now(fresh["id"])
    expect(fresh_run["status"] == "completed", f"another job's cost was counted: {fresh_run['status']}")
    expect(len(calls) == 3, f"fresh job executed {len(calls) - 2} times instead of 1")
    other_run = await sched.run_now(other["id"])
    expect(other_run["status"] == "budget_blocked", f"job with own 5.0 spend was not blocked: {other_run['status']}")
    expect(len(calls) == 3, "blocked other job executed _execute_job")

    return (
        "0.99/1.0 allowed -> 1 call; 1.0/1.0 blocked -> 0 calls (finished_at set, daily_budget error, 0 tokens, 0 cost, persisted); "
        "1.5/1.0 blocked; yesterday 5.0 ignored; other job 5.0 ignored; own 5.0 blocked"
    )


async def _check_budget_factory_zero_calls() -> str:
    store = SessionStore(DATA_DIR / "budget_factory.db")
    factory_calls: list[str] = []

    def factory(cfg: Any, role: str) -> Any:
        factory_calls.append(role)
        raise RuntimeError("role_llm_factory must not run for a budget_blocked job")

    sched = JobScheduler(store, now_fn=lambda: T0, tick_seconds=0.05, role_llm_factory=factory)
    job = sched.create_job("budget-factory", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, daily_budget_usd=1.0)
    seed_run(store, job["id"], cost=1.0, started_at=T0.replace(minute=1))
    run = await sched.run_now(job["id"])
    expect(run["status"] == "budget_blocked", f"expected budget_blocked, got {run['status']}")
    expect(len(factory_calls) == 0, f"role_llm_factory called {len(factory_calls)} times: {factory_calls}")
    expect(run["error"] == "daily_budget_exceeded", f"unexpected error: {run['error']!r}")
    return "budget_blocked path made 0 role_llm_factory calls (real _execute_job, no stub)"


async def _check_budget_max_cost_single_run() -> str:
    store = SessionStore(DATA_DIR / "budget_maxcost.db")
    sched = make_scheduler(store)

    async def overspend(job: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=9, cost_usd=0.5, summary="overspent")

    install_stub(sched, overspend)
    job = sched.create_job("maxcost", WS, "*/15 * * * *", "prompt", {"prompt": "budget"}, max_cost_usd=0.25)
    run = await sched.run_now(job["id"])
    expect(run["status"] == "failed", f"single-run overspend (0.5 > 0.25) status={run['status']}")
    expect("max_cost_usd_exceeded" in str(run["error"]), f"error lacks max_cost_usd_exceeded: {run['error']!r}")
    expect(sched.get_job(job["id"])["last_status"] == "failed", "job.last_status after single-run overspend")
    return "completed outcome with cost 0.5 > max_cost_usd 0.25 is downgraded to failed with max_cost_usd_exceeded"


# ---------------------------------------------------------------------------
# 4. Concurrency / overlap guard
# ---------------------------------------------------------------------------


async def _check_overlap_same_instance() -> str:
    store = SessionStore(DATA_DIR / "overlap_same.db")
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow(job: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        if n == 1:
            started.set()
            await release.wait()
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=3, cost_usd=0.01, summary="done")

    sched = make_scheduler(store)
    calls = install_stub(sched, slow)
    job = sched.create_job("overlap-same", WS, "*/15 * * * *", "prompt", {"prompt": "overlap"})
    first_task = asyncio.create_task(sched.run_now(job["id"]))
    await asyncio.wait_for(started.wait(), timeout=5.0)
    second = await asyncio.wait_for(sched.run_now(job["id"]), timeout=5.0)
    expect(second["status"] == "skipped_overlap", f"second concurrent run status={second['status']}")
    expect(bool(second["finished_at"]), "skipped_overlap run lacks finished_at")
    expect(second["total_tokens"] == 0 and float(second["cost_usd"]) == 0.0, "skipped_overlap run consumed tokens/cost")
    expect(len(calls) == 1, f"slow stub called {len(calls)} times while first run still active")
    release.set()
    first = await asyncio.wait_for(first_task, timeout=5.0)
    expect(first["status"] == "completed", f"first run status={first['status']}")
    expect(len(calls) == 1, "first run did not finish cleanly")
    expect(first["id"] != second["id"], "overlap run reused the running run id")
    expect(not store.has_running_job_run(job["id"]), "has_running_job_run still true after completion")
    runs = store.list_job_runs(job["id"])
    statuses = sorted(str(r["status"]) for r in runs)
    expect(statuses == ["completed", "skipped_overlap"], f"persisted run statuses={statuses}")
    third = await sched.run_now(job["id"])
    expect(third["status"] == "completed", f"post-completion run status={third['status']}")
    expect(len(calls) == 2, f"post-completion run did not execute: calls={len(calls)}")
    return "2 concurrent run_now -> 1 completed + 1 skipped_overlap (finished_at set, 0 tokens, 0 cost); next run completed"


async def _check_overlap_cross_instance() -> str:
    store = SessionStore(DATA_DIR / "overlap_cross.db")
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_a(job: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        started.set()
        await release.wait()
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=4, cost_usd=0.01, summary="A done")

    async def quick_b(job: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=2, cost_usd=0.0, summary="B done")

    sched_a = make_scheduler(store)
    sched_b = make_scheduler(store)
    calls_a = install_stub(sched_a, slow_a)
    calls_b = install_stub(sched_b, quick_b)
    job = sched_a.create_job("overlap-cross", WS, "*/15 * * * *", "prompt", {"prompt": "overlap"})
    task_a = asyncio.create_task(sched_a.run_now(job["id"]))
    await asyncio.wait_for(started.wait(), timeout=5.0)
    blocked = await sched_b.run_now(job["id"])
    expect(blocked["status"] == "skipped_overlap", f"cross-instance run status={blocked['status']}")
    expect(bool(blocked["finished_at"]), "cross-instance skipped_overlap lacks finished_at")
    expect(blocked["total_tokens"] == 0 and float(blocked["cost_usd"]) == 0.0, "cross-instance overlap consumed tokens/cost")
    expect(len(calls_b) == 0, "scheduler B executed _execute_job while scheduler A held the DB running row")
    release.set()
    run_a = await asyncio.wait_for(task_a, timeout=5.0)
    expect(run_a["status"] == "completed", f"scheduler A run status={run_a['status']}")
    expect(len(calls_a) == 1, "scheduler A calls")
    after = await sched_b.run_now(job["id"])
    expect(after["status"] == "completed", f"scheduler B run after A completion status={after['status']}")
    expect(len(calls_b) == 1, "scheduler B did not execute after A completed")
    expect(not store.has_running_job_run(job["id"]), "running row left after both schedulers finished")
    statuses = sorted(str(r["status"]) for r in store.list_job_runs(job["id"]))
    expect(statuses == ["completed", "completed", "skipped_overlap"], f"persisted run statuses={statuses}")
    return "scheduler A running -> scheduler B run_now skipped_overlap (DB has_running_job_run, 0 stub calls); A completes -> B runs completed"


# ---------------------------------------------------------------------------
# 5. Orphan recovery and scheduler lifecycle
# ---------------------------------------------------------------------------


async def _check_recovery_orphans_on_start() -> str:
    store = SessionStore(DATA_DIR / "recovery_start.db")
    sched = make_scheduler(store)
    ja = sched.create_job("rec-a", WS, "*/15 * * * *", "prompt", {"prompt": "a"})
    jb = sched.create_job("rec-b", WS, "*/15 * * * *", "prompt", {"prompt": "b"})
    jc = sched.create_job("rec-c", WS, "*/15 * * * *", "prompt", {"prompt": "c"})
    o1 = seed_run(store, ja["id"], started_at=T0 - timedelta(minutes=5), status="running", run_id="orphan_a1")
    o2 = seed_run(store, ja["id"], started_at=T0 - timedelta(minutes=4), status="running", run_id="orphan_a2")
    o3 = seed_run(store, jb["id"], started_at=T0 - timedelta(minutes=3), status="running", run_id="orphan_b1")
    expect(sched.recovered_on_start == 0, "recovered_on_start must start at 0")
    expect(sched._loop_task is None, "__init__ must not start the loop task")
    expect(
        store.has_running_job_run(ja["id"]) and store.has_running_job_run(jb["id"]),
        "orphan running rows not visible before start",
    )
    expect(not store.has_running_job_run(jc["id"]), "unrelated job reports a running row")
    await sched.start()
    try:
        expect(sched.recovered_on_start == 3, f"recovered_on_start={sched.recovered_on_start} (expected 3)")
        expect(sched._loop_task is not None and not sched._loop_task.done(), "loop task not running after start")
        for rid in (o1, o2, o3):
            row = store.get_job_run(rid)
            expect(row is not None and row["status"] == "failed", f"{rid}: status={row['status'] if row else None}")
            expect(row["error"] == "interrupted_on_restart", f"{rid}: error={row['error']!r}")
            expect(bool(row["finished_at"]), f"{rid}: finished_at missing")
        expect(
            not store.has_running_job_run(ja["id"]) and not store.has_running_job_run(jb["id"]),
            "running rows left after start recovery",
        )
        expect(sched.get_job(ja["id"])["last_status"] == "failed", "job A last_status")
        expect(sched.get_job(jb["id"])["last_status"] == "failed", "job B last_status")
        expect(sched.get_job(jc["id"])["last_status"] is None, "unrelated job C last_status changed")
        first_task = sched._loop_task
        await sched.start()
        expect(sched._loop_task is first_task, "second start() replaced the running loop task")
        expect(sched.recovered_on_start == 3, "second start() re-ran recovery")
        await asyncio.sleep(0.15)
        expect(
            store.get_job_run(o1)["status"] == "failed" and store.get_job_run(o1)["error"] == "interrupted_on_restart",
            "orphan state mutated by later ticks",
        )
        expect(store.list_job_runs(jc["id"]) == [], "unrelated job was triggered")
    finally:
        await sched.stop()
    expect(sched._loop_task is None, "loop task not cleared after stop")
    expect(not sched._job_tasks, "job tasks not cleared after stop")
    expect(not _scheduler_leftover_tasks(), f"leftover tasks: {_scheduler_leftover_tasks()}")
    return (
        "3 running orphans across 2 jobs -> failed + interrupted_on_restart + finished_at; job.last_status=failed; "
        "recovered_on_start=3; second start idempotent; stop clean"
    )


async def _check_recovery_run_now_no_auto_recovery() -> str:
    store = SessionStore(DATA_DIR / "recovery_runnow.db")
    sched = make_scheduler(store)
    job = sched.create_job("rec-runnow", WS, "*/15 * * * *", "prompt", {"prompt": "rn"})
    orphan = seed_run(store, job["id"], started_at=T0 - timedelta(minutes=1), status="running", run_id="orphan_rn")
    expect(sched.recovered_on_start == 0 and sched._loop_task is None, "constructor state")

    async def quick(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=2, cost_usd=0.0, summary="ok")

    calls = install_stub(sched, quick)
    run = await sched.run_now(job["id"])
    expect(run["status"] == "skipped_overlap", f"run_now with orphan running row status={run['status']}")
    expect(bool(run["finished_at"]), "skipped_overlap finished_at")
    expect(len(calls) == 0, "run_now executed stub while orphan row still running")
    row = store.get_job_run(orphan)
    expect(row["status"] == "running", f"run_now auto-recovered orphan: status={row['status']}")
    expect(sched.recovered_on_start == 0 and sched._loop_task is None, "run_now started loop or recovery counter")
    expect(sched.get_job(job["id"])["last_status"] == "skipped_overlap", "job.last_status after overlap")
    recovered = sched.recover_orphaned_runs()
    expect(recovered == 1, f"recover_orphaned_runs returned {recovered}")
    row = store.get_job_run(orphan)
    expect(
        row["status"] == "failed" and row["error"] == "interrupted_on_restart" and bool(row["finished_at"]),
        "explicit recovery result",
    )
    expect(sched.get_job(job["id"])["last_status"] == "failed", "job.last_status after explicit recovery")
    expect(not store.has_running_job_run(job["id"]), "has_running_job_run after explicit recovery")
    again = await sched.run_now(job["id"])
    expect(again["status"] == "completed" and len(calls) == 1, f"post-recovery run status={again['status']} calls={len(calls)}")
    return (
        "__init__/run_now did not auto-recover (orphan stayed running, run_now -> skipped_overlap); "
        "explicit recover_orphaned_runs()=1 -> failed/interrupted_on_restart; next run completed"
    )


async def _check_lifecycle_due_job_auto_trigger() -> str:
    store = SessionStore(DATA_DIR / "lifecycle_due.db")
    sched = make_scheduler(store, tick_seconds=0.05)

    async def quick(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=4, cost_usd=0.01, summary="auto ok")

    calls = install_stub(sched, quick)
    job = sched.create_job("due-job", WS, "*/5 * * * *", "prompt", {"prompt": "due"})
    paused = sched.create_job("paused-due", WS, "*/5 * * * *", "prompt", {"prompt": "paused"}, enabled=False)
    past = (T0 - timedelta(minutes=1)).isoformat()
    store.update_scheduled_job(job["id"], {"next_run_at": past})
    store.update_scheduled_job(paused["id"], {"next_run_at": past})
    await sched.start()
    try:
        deadline = time.monotonic() + 6.0
        completed_runs: list[dict[str, Any]] = []
        while time.monotonic() < deadline:
            completed_runs = [r for r in store.list_job_runs(job["id"]) if r["status"] == "completed"]
            if completed_runs:
                break
            await asyncio.sleep(0.05)
        expect(len(completed_runs) == 1, f"due job completed runs={len(completed_runs)} within 6s")
        expect(len(calls) == 1, f"due job stub calls={len(calls)}")
        expect(store.list_job_runs(paused["id"]) == [], "paused (enabled=False) job was triggered")
        current = sched.get_job(job["id"])
        next_at = datetime.fromisoformat(current["next_run_at"])
        expected_next = CronSchedule("*/5 * * * *").next_run(T0)
        expect(next_at > T0, f"next_run_at not advanced into the future: {current['next_run_at']}")
        expect(next_at == expected_next, f"next_run_at={current['next_run_at']} expected={expected_next.isoformat()}")
        expect(current["last_status"] == "completed", f"job.last_status={current['last_status']}")
        await asyncio.sleep(0.25)
        expect(len(store.list_job_runs(job["id"])) == 1, "due job triggered more than once on later ticks")
        expect(len(calls) == 1, "stub called again on later ticks")
    finally:
        await sched.stop()
    expect(sched._loop_task is None and not sched._job_tasks, "loop/task state after stop")
    expect(not _scheduler_leftover_tasks(), f"leftover tasks: {_scheduler_leftover_tasks()}")
    return (
        "background tick auto-triggered due job exactly once; next_run_at advanced to 12:05Z (> T0); "
        "paused due job untouched; stop clean"
    )


async def _check_lifecycle_stop_cancels_inflight() -> str:
    store = SessionStore(DATA_DIR / "lifecycle_stop.db")
    started = asyncio.Event()

    async def slow(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        started.set()
        await asyncio.Event().wait()
        return JobRunOutcome(status="completed")

    sched = make_scheduler(store, tick_seconds=0.05)
    install_stub(sched, slow)
    job = sched.create_job("slow-job", WS, "*/5 * * * *", "prompt", {"prompt": "slow"})
    store.update_scheduled_job(job["id"], {"next_run_at": (T0 - timedelta(minutes=1)).isoformat()})
    await sched.start()
    stopped = False
    try:
        await asyncio.wait_for(started.wait(), timeout=6.0)
        running = [r for r in store.list_job_runs(job["id"]) if r["status"] == "running"]
        expect(len(running) == 1, f"running rows={len(running)} while slow stub active")
        expect(len(sched._job_tasks) >= 1, "scheduler._job_tasks empty while slow job active")
        await asyncio.wait_for(sched.stop(), timeout=15.0)
        stopped = True
    finally:
        if not stopped and (sched._loop_task is not None or sched._job_tasks):
            await sched.stop()
    expect(sched._loop_task is None, "_loop_task not None after stop")
    expect(not sched._job_tasks, f"_job_tasks not cleared: {sched._job_tasks}")
    runs = store.list_job_runs(job["id"])
    expect(len(runs) == 1, f"runs after stop={len(runs)}")
    run = runs[0]
    expect(run["status"] == "failed", f"cancelled run status={run['status']}")
    expect(run["error"] == "interrupted_on_shutdown", f"cancelled run error={run['error']!r}")
    expect(bool(run["finished_at"]), "cancelled run lacks finished_at")
    expect(sched.get_job(job["id"])["last_status"] == "failed", "job.last_status after stop cancellation")
    expect(not store.has_running_job_run(job["id"]), "running row left after stop")
    expect(not _scheduler_leftover_tasks(), f"leftover tasks after stop: {_scheduler_leftover_tasks()}")
    await sched.start()
    expect(sched.recovered_on_start == 0, f"restart recovered_on_start={sched.recovered_on_start} (no orphans expected)")
    expect(sched._loop_task is not None and not sched._loop_task.done(), "restart did not create loop task")
    await sched.stop()
    expect(sched._loop_task is None and not sched._job_tasks, "second stop state")
    expect(not _scheduler_leftover_tasks(), f"leftover tasks after second stop: {_scheduler_leftover_tasks()}")
    return (
        "in-flight slow job cancelled by stop() -> failed/interrupted_on_shutdown/finished_at; job.last_status=failed; "
        "no running rows; no leftover tasks; restart/stop clean"
    )


async def _check_lifecycle_start_stop_idempotent() -> str:
    store = SessionStore(DATA_DIR / "lifecycle_idem.db")
    sched = make_scheduler(store)
    await sched.start()
    first = sched._loop_task
    expect(first is not None and not first.done(), "start() did not create loop task")
    await sched.start()
    expect(sched._loop_task is first, "second start() replaced loop task")
    expect(sched.recovered_on_start == 0, "recovered_on_start non-zero on empty store")
    await sched.stop()
    expect(sched._loop_task is None and not sched._job_tasks, "stop() state")
    await sched.stop()
    expect(sched._loop_task is None and not sched._job_tasks, "second stop() state")
    await sched.start()
    second = sched._loop_task
    expect(second is not None and not second.done() and second is not first, "restart did not create a new loop task")
    await sched.stop()
    expect(sched._loop_task is None and not sched._job_tasks, "stop() after restart state")
    expect(not _scheduler_leftover_tasks(), f"leftover tasks: {_scheduler_leftover_tasks()}")
    return "start() idempotent (same loop task); stop() idempotent; restart creates a new loop task; stop clean"


# ---------------------------------------------------------------------------
# 6. Secret redaction (scheduler + store defence in depth)
# ---------------------------------------------------------------------------


def check_redaction_synthetic_sanity() -> str:
    for secret in SECRETS:
        redacted = redact_text(secret)
        expect(secret not in redacted, f"synthetic secret prefix {secret[:7]}... is not recognized by redact_text")
        expect("[REDACTED:" in redacted, f"redact_text output lacks marker for prefix {secret[:7]}...")
    return f"redact_text recognizes all {len(SECRETS)} synthetic secret patterns (sk-, ghp_, Bearer, AKIA)"


async def _check_redaction_stub_outcome() -> str:
    db = DATA_DIR / "redaction_stub.db"
    store = SessionStore(db)
    sched = make_scheduler(store)
    job = sched.create_job("redact-fail", WS, "*/15 * * * *", "prompt", {"prompt": "redact"})

    async def leaky(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(
            status="failed",
            exit_code=1,
            total_tokens=12,
            cost_usd=0.02,
            summary=f"leak {SECRET_SK} and {SECRET_GHP} done",
            error=f"auth {SECRET_BEARER} failed with {SECRET_AWS}",
        )

    install_stub(sched, leaky)
    run = await sched.run_now(job["id"])
    expect(run["status"] == "failed", f"run status={run['status']}")
    for field in ("summary", "error"):
        value = str(run.get(field) or "")
        expect_no_secret(value, f"run_now return {field}")
        expect("[REDACTED:" in value, f"run_now return {field} lacks redaction marker: {value[:100]!r}")
    persisted = store.get_job_run(run["id"])
    expect(persisted is not None, "persisted run missing")
    for field in ("summary", "error"):
        value = str(persisted.get(field) or "")
        expect_no_secret(value, f"persisted {field}")
        expect("[REDACTED:" in value, f"persisted {field} lacks redaction marker")
    rows = raw_job_runs(db, job["id"])
    expect(len(rows) == 1, f"raw job_runs rows={len(rows)}")
    expect_no_secret(str(rows[0][5] or "") + " " + str(rows[0][6] or ""), "raw SQL summary/error")
    expect(sched.get_job(job["id"])["last_status"] == "failed", "job.last_status after failed run")

    ok_job = sched.create_job("redact-ok", WS, "*/15 * * * *", "prompt", {"prompt": "redact"})

    async def leaky_ok(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(
            status="completed",
            exit_code=0,
            total_tokens=3,
            cost_usd=0.01,
            summary=f"done with {SECRET_SK} and {SECRET_GHP}",
            error=f"debug {SECRET_BEARER}",
        )

    install_stub(sched, leaky_ok)
    ok_run = await sched.run_now(ok_job["id"])
    expect(ok_run["status"] == "completed", f"completed run status={ok_run['status']}")
    for field in ("summary", "error"):
        value = str(ok_run.get(field) or "")
        expect_no_secret(value, f"completed run {field}")
    expect("[REDACTED:" in str(ok_run.get("summary") or ""), "completed summary lacks redaction marker")
    return "failed + completed outcomes: summary/error redacted in run_now return, persisted row and raw SQL (sk-, ghp_, Bearer, AKIA)"


def check_redaction_store_direct() -> str:
    db = DATA_DIR / "redaction_store.db"
    store = SessionStore(db)
    sched = make_scheduler(store)
    job = sched.create_job("redact-store", WS, "*/15 * * * *", "prompt", {"prompt": "redact"})
    rid = "jr_direct_redact_01"
    created = store.create_job_run(
        {
            "id": rid,
            "job_id": job["id"],
            "status": "completed",
            "started_at": T0.isoformat(),
            "finished_at": T0.isoformat(),
            "session_id": None,
            "exit_code": 0,
            "total_tokens": 1,
            "cost_usd": 0.0,
            "summary": f"direct {SECRET_SK} {SECRET_GHP}",
            "error": f"direct {SECRET_BEARER} {SECRET_AWS}",
        }
    )
    expect(created is not None, "create_job_run returned None")
    for field in ("summary", "error"):
        value = str(created.get(field) or "")
        expect_no_secret(value, f"create_job_run {field}")
        expect("[REDACTED:" in value, f"create_job_run {field} lacks redaction marker")
    updated = store.update_job_run(
        rid,
        {"summary": f"updated {SECRET_AWS} {SECRET_BEARER}", "error": f"updated {SECRET_GHP} {SECRET_SK}"},
    )
    expect(updated is not None, "update_job_run returned None")
    for field in ("summary", "error"):
        value = str(updated.get(field) or "")
        expect_no_secret(value, f"update_job_run {field}")
        expect("[REDACTED:" in value, f"update_job_run {field} lacks redaction marker")
    rows = raw_job_runs(db, job["id"])
    expect(len(rows) == 1, f"raw rows={len(rows)}")
    expect_no_secret(str(rows[0][5] or "") + " " + str(rows[0][6] or ""), "raw SQL row")
    return "store.create_job_run and store.update_job_run redact summary/error at the storage layer (verified via raw SQL)"


async def _check_redaction_exception_message() -> str:
    db = DATA_DIR / "redaction_exc.db"
    store = SessionStore(db)
    sched = make_scheduler(store)
    job = sched.create_job("redact-exc", WS, "*/15 * * * *", "prompt", {"prompt": "redact"})

    async def boom(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        raise RuntimeError(f"boom {SECRET_SK} {SECRET_BEARER} {SECRET_GHP} {SECRET_AWS}")

    install_stub(sched, boom)
    run = await sched.run_now(job["id"])
    expect(run["status"] == "failed", f"exception run status={run['status']}")
    error = str(run.get("error") or "")
    expect("RuntimeError" in error, f"error lacks exception type: {error[:120]!r}")
    expect_no_secret(error, "exception run.error")
    expect("[REDACTED:" in error, f"exception error lacks redaction marker: {error[:120]!r}")
    expect(bool(run["finished_at"]), "exception run lacks finished_at")
    persisted = store.get_job_run(run["id"])
    expect(persisted is not None and persisted["status"] == "failed", "persisted exception run")
    expect_no_secret(str(persisted.get("error") or ""), "persisted exception error")
    rows = raw_job_runs(db, job["id"])
    expect_no_secret(str(rows[0][6] or ""), "raw SQL exception error")
    expect(sched.get_job(job["id"])["last_status"] == "failed", "job.last_status after exception")
    return "exception message with 4 synthetic secrets -> failed run.error keeps RuntimeError prefix, redacts all secrets, finished_at set"


# ---------------------------------------------------------------------------
# 7. Input validation and update semantics
# ---------------------------------------------------------------------------


def check_validation_name_workspace() -> str:
    store = SessionStore(DATA_DIR / "validation_name_ws.db")
    sched = make_scheduler(store)
    bad_names: list[Any] = ["", "   ", "a" * 121, "bad\x01name", "bad\nname", "bad\x7fname", None, 123, ["x"]]
    for bad in bad_names:
        expect_raises(
            ScheduleValidationError,
            lambda b=bad: sched.create_job(b, WS, "*/15 * * * *", "prompt", {"prompt": "hi"}),
            f"name={bad!r}",
        )
    job = sched.create_job("  padded name  ", WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
    expect(job["name"] == "padded name", f"name not stripped: {job['name']!r}")
    job120 = sched.create_job("n" * 120, WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
    expect(job120["name"] == "n" * 120, "120-char name should be accepted")
    file_ws = TMP_ROOT / "ws_file.txt"
    file_ws.write_text("not a directory", encoding="utf-8")
    bad_workspaces: list[Any] = [str(TMP_ROOT / "no-such-ws"), str(file_ws), "", "   ", None, 123, ["x"]]
    for bad in bad_workspaces:
        expect_raises(
            ScheduleValidationError,
            lambda b=bad: sched.create_job("ws-bad", b, "*/15 * * * *", "prompt", {"prompt": "hi"}),
            f"workspace={bad!r}",
        )
    ok = sched.create_job("ws-ok", WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
    expect(Path(ok["workspace"]) == WS.resolve(), f"workspace not resolved: {ok['workspace']}")
    return (
        f"{len(bad_names)} invalid names + {len(bad_workspaces)} invalid workspaces rejected; "
        "strip + 120-char + resolved path accepted"
    )


def check_validation_payload_matrix() -> str:
    store = SessionStore(DATA_DIR / "validation_payload.db")
    sched = make_scheduler(store)
    counter = [0]

    def try_create(job_type: Any, payload: Any) -> None:
        counter[0] += 1
        sched.create_job(f"payload-{counter[0]}", WS, "*/15 * * * *", job_type, payload)

    bad_cases: list[tuple[str, Any, Any]] = [
        ("job_type shell", "shell", {"prompt": "hi"}),
        ("job_type empty", "", {"prompt": "hi"}),
        ("job_type whitespace", "   ", {"prompt": "hi"}),
        ("job_type None", None, {"prompt": "hi"}),
        ("job_type int", 123, {"prompt": "hi"}),
        ("job_type prompt;rm", "prompt;rm", {"prompt": "hi"}),
        ("payload list", "prompt", []),
        ("payload string", "prompt", "hello"),
        ("payload int", "prompt", 123),
        ("payload bool", "prompt", True),
        ("prompt missing", "prompt", {}),
        ("prompt empty", "prompt", {"prompt": ""}),
        ("prompt whitespace", "prompt", {"prompt": "   "}),
        ("prompt int", "prompt", {"prompt": 123}),
        ("prompt 20001 chars", "prompt", {"prompt": "x" * 20001}),
        ("prompt mode int", "prompt", {"prompt": "hi", "mode": 123}),
        ("prompt read_only str", "prompt", {"prompt": "hi", "read_only": "yes"}),
        ("payload NaN", "prompt", {"prompt": "hi", "temperature": float("nan")}),
        ("payload Infinity", "prompt", {"prompt": "hi", "temperature": float("inf")}),
        ("payload oversized 70KB", "ci_review", {"instructions": "x" * 70000}),
        ("recipe missing", "recipe", {}),
        ("recipe empty", "recipe", {"recipe": ""}),
        ("recipe int", "recipe", {"recipe": 123}),
        ("recipe unknown", "recipe", {"recipe": "nope-missing-recipe"}),
        ("recipe params list", "recipe", {"recipe": "v67-demo", "params": []}),
        ("recipe params non-str value", "recipe", {"recipe": "v67-demo", "params": dict(k=1)}),
        ("ci_review fail_on bogus", "ci_review", {"fail_on": "bogus"}),
        ("ci_review fail_on int", "ci_review", {"fail_on": 123}),
        ("ci_review max_steps 1", "ci_review", {"max_steps": 1}),
        ("ci_review max_steps 13", "ci_review", {"max_steps": 13}),
        ("ci_review max_steps True", "ci_review", {"max_steps": True}),
        ("ci_review max_steps str", "ci_review", {"max_steps": "6"}),
        ("ci_review max_steps float", "ci_review", {"max_steps": 2.5}),
        ("ci_review max_steps 0", "ci_review", {"max_steps": 0}),
        ("ci_review focus str", "ci_review", {"focus": "src"}),
        ("ci_review focus non-str item", "ci_review", {"focus": ["src", 1]}),
        ("ci_review base int", "ci_review", {"base": 123}),
        ("ci_review instructions int", "ci_review", {"instructions": 123}),
    ]
    bad: list[str] = []
    for label, job_type, payload in bad_cases:
        try:
            try_create(job_type, payload)
            bad.append(f"{label}: accepted")
        except ScheduleValidationError:
            pass
        except Exception as exc:  # noqa: BLE001
            bad.append(f"{label}: {type(exc).__name__} instead of ScheduleValidationError")
    expect(not bad, "; ".join(bad))

    good_cases: list[tuple[str, Any, Any]] = [
        ("prompt 20000 chars", "prompt", {"prompt": "x" * 20000}),
        ("prompt read_only True", "prompt", {"prompt": "hi", "read_only": True}),
        ("prompt mode plan", "prompt", {"prompt": "hi", "mode": "plan"}),
        ("recipe params str", "recipe", {"recipe": "v67-demo", "params": dict(k="v")}),
        ("ci_review empty", "ci_review", {}),
        ("ci_review fail_on none", "ci_review", {"fail_on": "none"}),
        ("ci_review fail_on HIGH", "ci_review", {"fail_on": "HIGH"}),
        ("ci_review max_steps 2", "ci_review", {"max_steps": 2}),
        ("ci_review max_steps 12", "ci_review", {"max_steps": 12}),
        ("ci_review focus list", "ci_review", {"focus": ["src"]}),
        ("ci_review base str", "ci_review", {"base": "main"}),
        ("ci_review instructions str", "ci_review", {"instructions": "focus on auth"}),
    ]
    for label, job_type, payload in good_cases:
        try:
            try_create(job_type, payload)
        except Exception as exc:  # noqa: BLE001
            bad.append(f"{label}: {type(exc).__name__}: {exc}")
    expect(not bad, "; ".join(bad))
    upper = sched.create_job("upper-type", WS, "*/15 * * * *", " PROMPT ", {"prompt": "hi"})
    expect(upper["job_type"] == "prompt", f"job_type normalization: {upper['job_type']!r}")
    return (
        f"{len(bad_cases)} invalid payload/job_type combinations rejected with ScheduleValidationError; "
        f"{len(good_cases)} valid boundary cases accepted; job_type normalized"
    )


def check_validation_amounts_defaults() -> str:
    store = SessionStore(DATA_DIR / "validation_amounts.db")
    sched = make_scheduler(store)
    bad_values: list[Any] = [
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -1,
        -0.01,
        "0.25",
        "abc",
        None,
        True,
        False,
        [1],
        10 ** 400,
    ]
    bad: list[str] = []
    for field in ("max_cost_usd", "daily_budget_usd"):
        for bad_value in bad_values:
            kwargs = {field: bad_value}
            try:
                sched.create_job("amount-bad", WS, "*/15 * * * *", "prompt", {"prompt": "hi"}, **kwargs)
                bad.append(f"{field}={bad_value!r}: accepted")
            except ScheduleValidationError:
                pass
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{field}={bad_value!r}: {type(exc).__name__} instead of ScheduleValidationError")
    expect(not bad, "; ".join(bad))
    for field in ("max_cost_usd", "daily_budget_usd"):
        for good in (0.01, 1, 2.5):
            kwargs = {field: good}
            job = sched.create_job("amount-ok", WS, "*/15 * * * *", "prompt", {"prompt": "hi"}, **kwargs)
            expect(float(job[field]) == float(good), f"{field} stored as {job[field]!r} instead of {good}")
    defaults = sched.create_job("defaults", WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
    expect(float(defaults["max_cost_usd"]) == 0.25, f"default max_cost_usd={defaults['max_cost_usd']}")
    expect(float(defaults["daily_budget_usd"]) == 1.0, f"default daily_budget_usd={defaults['daily_budget_usd']}")
    expect(defaults["permission_mode"] == "auto", f"default permission_mode={defaults['permission_mode']}")
    expect(defaults["enabled"] is True, f"default enabled={defaults['enabled']!r}")
    expect(defaults["last_run_at"] is None and defaults["last_status"] is None, "new job should have empty last_run_at/last_status")
    next_at = datetime.fromisoformat(defaults["next_run_at"])
    expect(next_at == CronSchedule("*/15 * * * *").next_run(T0), f"next_run_at={defaults['next_run_at']} not the next quarter hour")
    expect(next_at > T0, "next_run_at must be in the future")
    return (
        f"{len(bad_values)} invalid values x 2 amount fields rejected with ScheduleValidationError; "
        "0.01/1/2.5 accepted; defaults max_cost=0.25 daily_budget=1.0 mode=auto enabled=True next_run_at=12:15Z"
    )


async def _check_validation_update_and_unknown() -> str:
    store = SessionStore(DATA_DIR / "validation_update.db")
    sched = make_scheduler(store)
    job = sched.create_job("upd", WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
    jid = job["id"]
    for key in ("bogus", "id", "workspace", "job_type", "next_run_at", "last_status", "last_run_at", "created_at"):
        expect_raises(
            ScheduleValidationError,
            lambda k=key: sched.update_job(jid, **{k: "x"}),
            f"update unknown/immutable key {key}",
        )
    expect_raises(JobNotFoundError, lambda: sched.update_job("job_missing", name="x"), "update missing job")
    expect_raises(JobNotFoundError, lambda: sched.pause_job("job_missing"), "pause missing job")
    expect_raises(JobNotFoundError, lambda: sched.resume_job("job_missing"), "resume missing job")
    expect(sched.delete_job("job_missing") is False, "delete missing job should return False")
    expect(sched.get_job("job_missing") is None, "get_job missing should return None")
    expect(sched.get_run("jr_missing") is None, "get_run missing should return None")
    expect(sched.list_runs("job_missing") == [], "list_runs missing should return []")
    try:
        await sched.run_now("job_missing")
        raise AssertionError("run_now missing job did not raise")
    except JobNotFoundError:
        pass
    updated = sched.update_job(
        jid,
        name="renamed",
        cron_expr="0 3 * * *",
        daily_budget_usd=2.5,
        max_cost_usd=0.5,
        permission_mode="strict",
        payload={"prompt": "updated"},
    )
    expect(updated["name"] == "renamed" and updated["cron_expr"] == "0 3 * * *", "update name/cron")
    expect(float(updated["daily_budget_usd"]) == 2.5 and float(updated["max_cost_usd"]) == 0.5, "update amounts")
    expect(updated["permission_mode"] == "strict", "update permission_mode")
    expect(updated["payload"] == {"prompt": "updated"}, f"update payload: {updated['payload']!r}")
    expect(
        datetime.fromisoformat(updated["next_run_at"]) == CronSchedule("0 3 * * *").next_run(T0),
        f"cron change did not recompute next_run_at: {updated['next_run_at']}",
    )
    paused = sched.pause_job(jid)
    expect(paused["enabled"] is False, "pause_job enabled")
    resumed = sched.resume_job(jid)
    expect(resumed["enabled"] is True, "resume_job enabled")
    expect(
        datetime.fromisoformat(resumed["next_run_at"]) == CronSchedule("0 3 * * *").next_run(T0),
        "resume_job did not recompute next_run_at",
    )
    off = sched.update_job(jid, enabled=False)
    expect(off["enabled"] is False, "update enabled=False")
    on = sched.update_job(jid, enabled=True)
    expect(
        on["enabled"] is True and datetime.fromisoformat(on["next_run_at"]) == CronSchedule("0 3 * * *").next_run(T0),
        "update enabled True transition did not recompute next_run_at",
    )
    for bad_call, label in (
        (lambda: sched.update_job(jid, cron_expr="0 0 31 4 *"), "unreachable cron"),
        (lambda: sched.update_job(jid, permission_mode="turbo"), "turbo"),
        (lambda: sched.update_job(jid, payload={"prompt": ""}), "empty prompt"),
        (lambda: sched.update_job(jid, daily_budget_usd=-1), "negative budget"),
    ):
        expect_raises(ScheduleValidationError, bad_call, label)
    final = sched.get_job(jid)
    expect(
        final["permission_mode"] == "strict" and final["payload"] == {"prompt": "updated"} and float(final["daily_budget_usd"]) == 2.5,
        "rejected updates mutated the stored job",
    )
    expect(final["cron_expr"] == "0 3 * * *", "rejected cron update mutated stored cron")
    return (
        "unknown/immutable update keys rejected; missing ids raise JobNotFoundError / return False/None/[]; "
        "valid updates + pause/resume recompute next_run_at; rejected updates leave stored job intact"
    )


# ---------------------------------------------------------------------------
# 8. REST API (/api/schedules*) and lifespan
# ---------------------------------------------------------------------------


def _rest_app(db_name: str, token: str = "") -> tuple[Any, Path]:
    db = DATA_DIR / db_name
    app = create_app(Settings(_env_file=None, forge_db_path=str(db), forge_api_token=token))
    return app, db


def _seed_today_cost(db: Path, job_id: str, cost: float) -> str:
    now_real = datetime.now(timezone.utc)
    day_start = now_real.replace(hour=0, minute=0, second=0, microsecond=0)
    store = SessionStore(db)
    return seed_run(store, job_id, cost=cost, started_at=day_start + timedelta(seconds=1))


def _threading_scheduler_leftovers() -> list[str]:
    import threading

    return [t.name for t in threading.enumerate() if t.is_alive() and "scheduler" in t.name.lower()]


def check_rest_crud_lifecycle() -> str:
    app, db = _rest_app("rest_crud.db")
    store = SessionStore(db)
    expected_keys = {
        "id",
        "name",
        "workspace",
        "cron_expr",
        "job_type",
        "payload",
        "enabled",
        "max_cost_usd",
        "daily_budget_usd",
        "permission_mode",
        "next_run_at",
        "last_run_at",
        "last_status",
        "created_at",
        "updated_at",
    }
    with TestClient(app) as client:
        body = {
            "name": "rest-crud",
            "workspace": str(WS),
            "cron_expr": "*/15 * * * *",
            "job_type": "prompt",
            "payload": {"prompt": "rest hello", "mode": "plan"},
            "enabled": True,
            "max_cost_usd": 0.25,
            "daily_budget_usd": 1.0,
            "permission_mode": "default",
        }
        resp = client.post("/api/schedules", json=body)
        expect(resp.status_code == 200, f"POST /api/schedules -> {resp.status_code}: {resp.text[:200]}")
        job = resp.json()
        missing = expected_keys - set(job.keys())
        expect(not missing, f"POST response missing job keys: {sorted(missing)}")
        jid = job["id"]
        expect(jid.startswith("job_"), f"job id format: {jid}")
        expect(job["name"] == "rest-crud" and job["enabled"] is True, "POST response name/enabled")
        expect(job["permission_mode"] == "default" and job["job_type"] == "prompt", "POST response mode/type")
        expect(job["payload"].get("prompt") == "rest hello" and job["payload"].get("mode") == "plan", "POST response payload")
        expect(float(job["max_cost_usd"]) == 0.25 and float(job["daily_budget_usd"]) == 1.0, "POST response amounts")
        expect(job["last_run_at"] is None and job["last_status"] is None, "new REST job last_* fields")

        listing = client.get("/api/schedules")
        expect(listing.status_code == 200, f"GET /api/schedules -> {listing.status_code}")
        data = listing.json()
        expect(data.get("count") == len(data.get("schedules", [])) and data["count"] >= 1, "list count mismatch")
        expect(any(item["id"] == jid for item in data["schedules"]), "created job missing from list")

        single = client.get(f"/api/schedules/{jid}")
        expect(single.status_code == 200 and single.json()["id"] == jid, "GET /api/schedules/{id}")

        patched = client.patch(
            f"/api/schedules/{jid}",
            json={
                "name": "rest-crud-renamed",
                "cron_expr": "0 3 * * *",
                "daily_budget_usd": 2.0,
                "max_cost_usd": 0.5,
                "permission_mode": "strict",
            },
        )
        expect(patched.status_code == 200, f"PATCH -> {patched.status_code}: {patched.text[:200]}")
        updated = patched.json()
        expect(updated["name"] == "rest-crud-renamed" and updated["cron_expr"] == "0 3 * * *", "PATCH name/cron")
        expect(float(updated["daily_budget_usd"]) == 2.0 and float(updated["max_cost_usd"]) == 0.5, "PATCH amounts")
        expect(updated["permission_mode"] == "strict", "PATCH permission_mode")
        expect(updated["next_run_at"] != job["next_run_at"], "PATCH cron did not recompute next_run_at")

        paused = client.post(f"/api/schedules/{jid}/pause")
        expect(paused.status_code == 200 and paused.json()["enabled"] is False, f"POST pause -> {paused.status_code}")
        resumed = client.post(f"/api/schedules/{jid}/resume")
        expect(resumed.status_code == 200 and resumed.json()["enabled"] is True, f"POST resume -> {resumed.status_code}")

        seed_rid = _seed_today_cost(db, jid, 2.0)
        expect(store.get_job_run(seed_rid) is not None, "seed run not visible to REST store")
        run_resp = client.post(f"/api/schedules/{jid}/run-now")
        expect(run_resp.status_code == 200, f"POST run-now -> {run_resp.status_code}: {run_resp.text[:200]}")
        run = run_resp.json()
        expect(run["status"] == "budget_blocked", f"run-now status={run['status']}")
        expect(bool(run["finished_at"]), "run-now budget_blocked finished_at")
        expect("daily_budget" in str(run["error"]), f"run-now error={run['error']!r}")
        expect(run["total_tokens"] == 0 and float(run["cost_usd"]) == 0.0, "run-now budget_blocked consumed tokens/cost")

        runs_resp = client.get(f"/api/schedules/{jid}/runs")
        expect(runs_resp.status_code == 200, f"GET runs -> {runs_resp.status_code}")
        runs_data = runs_resp.json()
        expect(runs_data.get("job_id") == jid, "runs job_id mismatch")
        expect(runs_data.get("count") == len(runs_data.get("runs", [])) and runs_data["count"] >= 1, "runs count mismatch")
        expect(any(r["id"] == run["id"] for r in runs_data["runs"]), "budget_blocked run missing from runs history")

        for label, method, path in (
            ("GET job", "get", "/api/schedules/job_missing"),
            ("PATCH job", "patch", "/api/schedules/job_missing"),
            ("DELETE job", "delete", "/api/schedules/job_missing"),
            ("pause job", "post", "/api/schedules/job_missing/pause"),
            ("resume job", "post", "/api/schedules/job_missing/resume"),
            ("run-now job", "post", "/api/schedules/job_missing/run-now"),
            ("runs job", "get", "/api/schedules/job_missing/runs"),
        ):
            kwargs = {"json": {"name": "x"} } if method == "patch" else {}
            r = getattr(client, method)(path, **kwargs)
            expect(r.status_code == 404, f"{label} missing -> {r.status_code}: {r.text[:160]}")

        deleted = client.delete(f"/api/schedules/{jid}")
        expect(
            deleted.status_code == 200 and deleted.json() == {"deleted": True, "id": jid},
            f"DELETE -> {deleted.status_code}: {deleted.text[:160]}",
        )
        expect(client.get(f"/api/schedules/{jid}").status_code == 404, "GET after delete")
        expect(client.delete(f"/api/schedules/{jid}").status_code == 404, "second DELETE")
        expect(store.get_job_run(run["id"]) is None and store.get_job_run(seed_rid) is None, "runs survived job deletion")
        with sqlite3.connect(str(db)) as conn:
            runs_left = conn.execute("SELECT COUNT(*) FROM job_runs WHERE job_id = ?", (jid,)).fetchone()[0]
            jobs_left = conn.execute("SELECT COUNT(*) FROM scheduled_jobs WHERE id = ?", (jid,)).fetchone()[0]
        expect(runs_left == 0 and jobs_left == 0, f"cascade check: runs={runs_left} jobs={jobs_left}")
    return (
        "POST -> list/get -> PATCH -> pause/resume -> budget_blocked run-now -> runs history -> DELETE cascade "
        "(0 job_runs left); all 7 missing-id routes -> 404; second DELETE -> 404"
    )


def check_rest_boundaries() -> str:
    app, _db = _rest_app("rest_bounds.db")
    with TestClient(app) as client:
        base = {"workspace": str(WS), "cron_expr": "*/15 * * * *", "job_type": "prompt", "payload": {"prompt": "hi"} }
        outside: list[tuple[str, str]] = []
        sysroot = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
        if sysroot and Path(sysroot).is_dir():
            outside.append(("SystemRoot", sysroot))
        if Path("/etc").is_dir():
            outside.append(("/etc", "/etc"))
        dotdot = str(Path(tempfile.gettempdir()) / ".." / ".." / "..")
        if Path(dotdot).resolve().is_dir():
            outside.append(("tempdir/../../..", dotdot))
        tested = 0
        for label, path in outside:
            body = dict(base)
            body["workspace"] = path
            r = client.post("/api/schedules", json=body)
            expect(r.status_code == 403, f"outside workspace {label} ({path}) -> {r.status_code}: {r.text[:160]}")
            tested += 1
        expect(tested >= 1, "no existing outside directory available for boundary checks")

        missing = dict(base)
        missing["workspace"] = str(TMP_ROOT / "missing-ws")
        r = client.post("/api/schedules", json=missing)
        expect(r.status_code == 400, f"missing workspace -> {r.status_code}: {r.text[:160]}")

        bad_bodies: list[tuple[str, dict[str, Any]]] = [
            ("4-field cron", {"cron_expr": "* * * *"}),
            ("minute 60", {"cron_expr": "60 * * * *"}),
            ("unreachable 31 April", {"cron_expr": "0 0 31 4 *"}),
            ("oversize cron step", {"cron_expr": "*/" + "9" * 5000 + " * * * *"}),
            ("turbo", {"permission_mode": "turbo"}),
            ("Turbo", {"permission_mode": "Turbo"}),
            (" TURBO ", {"permission_mode": " TURBO "}),
            ("empty prompt", {"payload": {"prompt": ""} }),
            ("missing prompt", {"payload": {} }),
            ("bad job_type", {"job_type": "shell"}),
            ("zero daily budget", {"daily_budget_usd": 0}),
            ("negative max cost", {"max_cost_usd": -1}),
            ("unknown recipe", {"job_type": "recipe", "payload": {"recipe": "nope-missing"} }),
            ("control char name", {"name": "bad\x01name"}),
        ]
        for label, overrides in bad_bodies:
            body = dict(base)
            body.update(overrides)
            r = client.post("/api/schedules", json=body)
            expect(r.status_code == 400, f"{label} -> {r.status_code}: {r.text[:160]}")

        created = client.post("/api/schedules", json=base)
        expect(created.status_code == 200, f"create for PATCH tests -> {created.status_code}: {created.text[:160]}")
        jid = created.json()["id"]
        for variant in ("turbo", " TURBO ", "TuRbO"):
            r = client.patch(f"/api/schedules/{jid}", json={"permission_mode": variant})
            expect(r.status_code == 400, f"PATCH turbo variant {variant!r} -> {r.status_code}: {r.text[:160]}")
        expect(client.get(f"/api/schedules/{jid}").json()["permission_mode"] == "auto", "PATCH turbo mutated permission_mode")
        r = client.patch(f"/api/schedules/{jid}", json={"cron_expr": "0 0 31 4 *"})
        expect(r.status_code == 400, f"PATCH unreachable cron -> {r.status_code}: {r.text[:160]}")
        r = client.patch(f"/api/schedules/{jid}", json={"daily_budget_usd": 0})
        expect(r.status_code == 400, f"PATCH zero budget -> {r.status_code}: {r.text[:160]}")
        r = client.patch("/api/schedules/job_missing", json={"name": "x"})
        expect(r.status_code == 404, f"PATCH missing id -> {r.status_code}")

        r = client.post("/api/schedules", json={"workspace": str(WS)})
        expect(r.status_code == 422, f"POST missing cron_expr -> {r.status_code} (expected 422)")
        r = client.post(
            "/api/schedules",
            json={"workspace": str(WS), "cron_expr": "*/15 * * * *", "job_type": "prompt", "payload": ["not", "dict"]},
        )
        expect(r.status_code == 422, f"POST non-dict payload -> {r.status_code} (expected 422)")
        r = client.get(f"/api/schedules/{jid}/runs?limit=abc")
        expect(r.status_code == 422, f"GET runs limit=abc -> {r.status_code} (expected 422)")
        client.delete(f"/api/schedules/{jid}")
    return (
        f"{tested} outside workspaces -> 403; missing dir -> 400; {len(bad_bodies)} invalid POST bodies -> 400; "
        "PATCH turbo variants / unreachable cron / zero budget -> 400 with stored job intact; missing id -> 404; schema errors -> 422"
    )


def check_rest_auth_guard() -> str:
    token = "v67-rest-token-7f3a9c2b"
    app, _db = _rest_app("rest_auth.db", token=token)
    with TestClient(app) as client:
        r = client.get("/api/schedules")
        expect(r.status_code == 401, f"GET /api/schedules without token -> {r.status_code}")
        r = client.get("/api/schedules", headers={"Authorization": f"Bearer {token}"})
        expect(r.status_code == 200, f"GET /api/schedules with Bearer -> {r.status_code}: {r.text[:160]}")
        r = client.get("/api/schedules", headers={"X-Forge-Token": token})
        expect(r.status_code == 200, f"GET /api/schedules with X-Forge-Token -> {r.status_code}")
        r = client.post(
            "/api/schedules",
            json={"workspace": str(WS), "cron_expr": "*/15 * * * *", "job_type": "prompt", "payload": {"prompt": "hi"} },
        )
        expect(r.status_code == 401, f"POST /api/schedules without token -> {r.status_code}")
        r = client.get("/api/health")
        expect(r.status_code == 200, f"GET /api/health without token -> {r.status_code}")
    return "token-protected app: GET/POST /api/schedules without token -> 401; Bearer and X-Forge-Token -> 200; /api/health exempt"


def check_rest_lifespan_scheduler() -> str:
    db = DATA_DIR / "rest_lifespan.db"
    os.environ["FORGE_ENABLE_SCHEDULER"] = "true"
    try:
        app = create_app(Settings(_env_file=None, forge_db_path=str(db), forge_api_token=""))
        store = SessionStore(db)
        sched = app.state.scheduler
        job = sched.create_job("lifespan-job", WS, "*/15 * * * *", "prompt", {"prompt": "hi"})
        orphan_id = seed_run(store, job["id"], started_at=T0 - timedelta(minutes=1), status="running", run_id="orphan_lifespan")
        expect(sched.recovered_on_start == 0 and sched._loop_task is None, "scheduler started before lifespan")
        with TestClient(app) as client:
            expect(
                sched._loop_task is not None and not sched._loop_task.done(),
                "FORGE_ENABLE_SCHEDULER=true did not start the loop in lifespan",
            )
            expect(sched.recovered_on_start == 1, f"recovered_on_start={sched.recovered_on_start}")
            orphan = store.get_job_run(orphan_id)
            expect(
                orphan["status"] == "failed" and orphan["error"] == "interrupted_on_restart" and bool(orphan["finished_at"]),
                "lifespan start did not recover orphan",
            )
            expect(sched.get_job(job["id"])["last_status"] == "failed", "job.last_status after lifespan recovery")
            r = client.get("/api/schedules")
            expect(
                r.status_code == 200 and any(x["id"] == job["id"] for x in r.json()["schedules"]),
                "GET /api/schedules inside lifespan",
            )
        expect(sched._loop_task is None, "loop task not cleared after lifespan exit")
        expect(not sched._job_tasks, "job tasks left after lifespan exit")
        expect(not _threading_scheduler_leftovers(), f"scheduler threads left after lifespan exit: {_threading_scheduler_leftovers()}")
        os.environ.pop("FORGE_ENABLE_SCHEDULER", None)
        app_off = create_app(Settings(_env_file=None, forge_db_path=str(DATA_DIR / "rest_lifespan_off.db"), forge_api_token=""))
        sched_off = app_off.state.scheduler
        with TestClient(app_off) as client:
            expect(sched_off._loop_task is None, "scheduler started without FORGE_ENABLE_SCHEDULER")
            expect(sched_off.recovered_on_start == 0, "recovery ran without FORGE_ENABLE_SCHEDULER")
            expect(client.get("/api/schedules").status_code == 200, "GET /api/schedules with scheduler off")
    finally:
        os.environ.pop("FORGE_ENABLE_SCHEDULER", None)
    return (
        "FORGE_ENABLE_SCHEDULER=true: lifespan start recovers 1 orphan (interrupted_on_restart) + loop running; "
        "exit stops loop with 0 tasks; flag unset: lifespan does not start or recover"
    )


# ---------------------------------------------------------------------------
# 9. CLI subprocess checks (forge schedule ...)
# ---------------------------------------------------------------------------


def _cli_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["FORGE_DB_PATH"] = str(CLI_DB)
    env["FORGE_DATA_DIR"] = str(DATA_DIR)
    env["FORGE_PLUGIN_DATA_DIR"] = str(DATA_DIR)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    env["TERM"] = "dumb"
    for key in (
        "OPENAI_API_KEY",
        "FORGE_API_KEY",
        "FORGE_API_TOKEN",
        "FORGE_FALLBACK_API_KEY",
        "DEEPSEEK_API_KEY",
        "FORGE_ENABLE_SCHEDULER",
    ):
        env.pop(key, None)
    return env


def run_cli(args: list[str], timeout: float = 90.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "forge_agent.cli", "schedule", *args],
        cwd=str(CLI_CWD),
        env=_cli_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def parse_cli_json(proc: subprocess.CompletedProcess[str]) -> Any:
    text = (proc.stdout or "").strip()
    expect(bool(text), f"CLI produced empty stdout (rc={proc.returncode}, stderr={proc.stderr[:200]!r})")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                continue
    raise AssertionError(f"CLI stdout is not JSON: {text[:200]!r}")


def check_cli_lifecycle() -> str:
    add = run_cli(
        [
            "add",
            "--json",
            "--name",
            "v67-cli",
            "--workspace",
            str(WS),
            "--cron",
            "*/15 * * * *",
            "--type",
            "prompt",
            "--prompt",
            "hello from cli",
            "--mode",
            "plan",
            "--permission-mode",
            "default",
            "--max-cost",
            "0.5",
            "--daily-budget",
            "2.0",
        ]
    )
    expect(add.returncode == 0, f"add rc={add.returncode} stderr={add.stderr[:300]!r}")
    job = parse_cli_json(add)
    expect(isinstance(job, dict), f"add JSON type={type(job).__name__}")
    jid = job["id"]
    expect(jid.startswith("job_"), f"job id={jid}")
    expect(job["name"] == "v67-cli" and job["job_type"] == "prompt", "add name/type")
    expect(job["permission_mode"] == "default", f"add permission_mode={job['permission_mode']}")
    expect(job["payload"].get("prompt") == "hello from cli" and job["payload"].get("mode") == "plan", f"add payload={job['payload']!r}")
    expect(float(job["max_cost_usd"]) == 0.5 and float(job["daily_budget_usd"]) == 2.0, "add amounts")
    expect(job["enabled"] is True, "add enabled")

    listing = run_cli(["list", "--json"])
    expect(listing.returncode == 0, f"list rc={listing.returncode} stderr={listing.stderr[:300]!r}")
    items = parse_cli_json(listing)
    expect(isinstance(items, list) and any(x["id"] == jid for x in items), "list missing created job")

    paused = run_cli(["pause", jid, "--json"])
    expect(paused.returncode == 0, f"pause rc={paused.returncode} stderr={paused.stderr[:300]!r}")
    expect(parse_cli_json(paused)["enabled"] is False, "pause enabled")

    resumed = run_cli(["resume", jid, "--json"])
    expect(resumed.returncode == 0, f"resume rc={resumed.returncode} stderr={resumed.stderr[:300]!r}")
    resumed_job = parse_cli_json(resumed)
    expect(resumed_job["enabled"] is True, "resume enabled")
    expect(
        datetime.fromisoformat(resumed_job["next_run_at"]) > datetime.now(timezone.utc),
        f"resume next_run_at not in future: {resumed_job['next_run_at']}",
    )

    history = run_cli(["history", jid, "--json"])
    expect(history.returncode == 0, f"history rc={history.returncode} stderr={history.stderr[:300]!r}")
    runs = parse_cli_json(history)
    expect(isinstance(runs, list) and runs == [], f"history should be empty, got {runs!r}")

    deleted = run_cli(["delete", jid, "--json"])
    expect(deleted.returncode == 0, f"delete rc={deleted.returncode} stderr={deleted.stderr[:300]!r}")
    expect(parse_cli_json(deleted) == {"deleted": True, "id": jid}, "delete JSON")
    listing2 = run_cli(["list", "--json"])
    expect(all(x["id"] != jid for x in parse_cli_json(listing2)), "deleted job still listed")
    again = run_cli(["delete", jid, "--json"])
    expect(again.returncode != 0, "second delete returned rc=0")
    missing_history = run_cli(["history", jid, "--json"])
    expect(missing_history.returncode != 0, "history of deleted job returned rc=0")
    return (
        "CLI add -> list -> pause -> resume -> history -> delete -> repeat delete non-zero / history non-zero; "
        "JSON outputs parsed; next_run_at in future after resume"
    )


def check_cli_run_now_budget_blocked() -> str:
    add = run_cli(
        [
            "add",
            "--json",
            "--name",
            "v67-cli-blocked",
            "--workspace",
            str(WS),
            "--cron",
            "*/15 * * * *",
            "--type",
            "prompt",
            "--prompt",
            "blocked cli run",
            "--daily-budget",
            "0.5",
            "--max-cost",
            "0.25",
        ]
    )
    expect(add.returncode == 0, f"add rc={add.returncode} stderr={add.stderr[:300]!r}")
    jid = parse_cli_json(add)["id"]
    try:
        seed_rid = _seed_today_cost(CLI_DB, jid, 0.5)
        proc = run_cli(["run-now", jid, "--json"])
        expect(proc.returncode != 0, "run-now budget_blocked returned rc=0 (expected non-zero because status != completed)")
        run = parse_cli_json(proc)
        expect(run["status"] == "budget_blocked", f"run-now status={run['status']}")
        expect(bool(run["finished_at"]), "run-now finished_at")
        expect("daily_budget" in str(run["error"]), f"run-now error={run['error']!r}")
        expect(run["total_tokens"] == 0 and float(run["cost_usd"]) == 0.0, "run-now consumed tokens/cost")
        expect(run["id"] != seed_rid, "run-now returned the seed run id")
        history = run_cli(["history", jid, "--json"])
        expect(history.returncode == 0, f"history rc={history.returncode} stderr={history.stderr[:300]!r}")
        runs = parse_cli_json(history)
        expect(any(r["id"] == run["id"] and r["status"] == "budget_blocked" for r in runs), "history missing budget_blocked run")
        store = SessionStore(CLI_DB)
        persisted = store.get_job_run(run["id"])
        expect(persisted is not None and persisted["status"] == "budget_blocked", "budget_blocked run not persisted")
        expect(store.get_scheduled_job(jid)["last_status"] == "budget_blocked", "job.last_status after CLI run-now block")
    finally:
        try:
            run_cli(["delete", jid, "--json"])
        except Exception:  # noqa: BLE001
            pass
    return (
        "CLI run-now on budget-exhausted job -> stdout JSON budget_blocked (finished_at set, daily_budget error, "
        "0 tokens, 0 cost), non-zero exit (status != completed), history contains the run, persisted in DB"
    )


def check_cli_invalid_inputs() -> str:
    before_items = parse_cli_json(run_cli(["list", "--json"]))
    before_ids = {str(x["id"]) for x in before_items}
    common = ["--workspace", str(WS), "--cron", "*/15 * * * *", "--type", "prompt", "--prompt", "hi"]
    cases: list[tuple[str, list[str], tuple[str, ...]]] = [
        ("permission-mode turbo", ["add", "--json", *common, "--permission-mode", "turbo"], ("forbidden", "not allowed")),
        ("permission-mode Turbo", ["add", "--json", *common, "--permission-mode", "Turbo"], ("forbidden", "not allowed")),
        ("permission-mode TURBO padded", ["add", "--json", *common, "--permission-mode", " TURBO "], ("forbidden", "not allowed")),
        ("cron garbage", ["add", "--json", "--workspace", str(WS), "--cron", "bad", "--type", "prompt", "--prompt", "hi"], ("Error:",)),
        ("cron 4 fields", ["add", "--json", "--workspace", str(WS), "--cron", "* * * *", "--type", "prompt", "--prompt", "hi"], ("Error:",)),
        ("cron unreachable", ["add", "--json", "--workspace", str(WS), "--cron", "0 0 31 4 *", "--type", "prompt", "--prompt", "hi"], ("Error:",)),
        ("cron oversize step", ["add", "--json", "--workspace", str(WS), "--cron", "*/" + "9" * 5000 + " * * * *", "--type", "prompt", "--prompt", "hi"], ("Error:",)),
        ("job type shell", ["add", "--json", "--workspace", str(WS), "--cron", "*/15 * * * *", "--type", "shell", "--prompt", "hi"], ("Error:",)),
        ("empty prompt", ["add", "--json", "--workspace", str(WS), "--cron", "*/15 * * * *", "--type", "prompt", "--prompt", ""], ("Error:",)),
        ("zero daily budget", ["add", "--json", *common, "--daily-budget", "0"], ("Error:",)),
        ("nan max cost", ["add", "--json", *common, "--max-cost", "nan"], ("Error:",)),
        ("missing cron option", ["add", "--json", "--workspace", str(WS), "--type", "prompt", "--prompt", "hi"], ()),
        ("run-now missing id", ["run-now", "job_missing"], ("Error:",)),
        ("pause missing id", ["pause", "job_missing"], ("Error:",)),
        ("resume missing id", ["resume", "job_missing"], ("Error:",)),
        ("history missing id", ["history", "job_missing"], ("Error:",)),
        ("delete missing id", ["delete", "job_missing"], ("Error:",)),
    ]
    bad: list[str] = []
    for label, args, expected_stderr in cases:
        proc = run_cli(args)
        if proc.returncode == 0:
            bad.append(f"{label}: rc=0 stdout={proc.stdout[:120]!r}")
            continue
        if expected_stderr:
            err = (proc.stderr or "").lower()
            if not any(token.lower() in err for token in expected_stderr):
                bad.append(f"{label}: stderr lacks {expected_stderr}: {proc.stderr[:160]!r}")
    expect(not bad, "; ".join(bad))
    listing = run_cli(["list", "--json"])
    items = parse_cli_json(listing) if listing.returncode == 0 else []
    after_ids = {str(x["id"]) for x in items}
    expect(after_ids == before_ids, f"invalid add calls changed the job set: {sorted(after_ids - before_ids)}")
    return f"{len(cases)} invalid CLI invocations exited non-zero with expected stderr markers; no jobs created by rejected adds"


# ---------------------------------------------------------------------------
# 10. Persistence consistency and cleanup
# ---------------------------------------------------------------------------


async def _check_persistence_multi_job() -> str:
    db = DATA_DIR / "persist.db"
    store = SessionStore(db)
    sched = make_scheduler(store)

    async def quick(job_arg: dict[str, Any], run_id: str, n: int) -> JobRunOutcome:
        return JobRunOutcome(status="completed", exit_code=0, total_tokens=2, cost_usd=0.0, summary="ok")

    install_stub(sched, quick)
    j1 = sched.create_job(
        "p1", WS, "*/15 * * * *", "prompt", {"prompt": "one"}, daily_budget_usd=1.0, max_cost_usd=0.25, permission_mode="strict"
    )
    j2 = sched.create_job(
        "p2", WS, "0 3 * * *", "recipe", {"recipe": "v67-demo"}, daily_budget_usd=2.0, max_cost_usd=0.5, permission_mode="default"
    )
    j3 = sched.create_job(
        "p3", WS, "0 0 1 * 1", "ci_review", {"fail_on": "none", "max_steps": 2}, permission_mode="auto"
    )
    sched.update_job(j2["id"], name="p2-renamed", daily_budget_usd=3.0)
    sched.pause_job(j3["id"])
    r1 = await sched.run_now(j1["id"])
    r2 = await sched.run_now(j2["id"])
    expect(r1["status"] == "completed" and r2["status"] == "completed", "seed runs for persistence")
    expect(sched.delete_job(j1["id"]) is True, "delete j1")
    store2 = SessionStore(db)
    jobs = store2.list_scheduled_jobs()
    by_id = {j["id"]: j for j in jobs}
    expect(set(by_id) == {j2["id"], j3["id"]}, f"jobs after delete: {sorted(by_id)}")
    expect(by_id[j2["id"]]["name"] == "p2-renamed" and float(by_id[j2["id"]]["daily_budget_usd"]) == 3.0, "j2 update persisted")
    expect(by_id[j2["id"]]["payload"] == {"recipe": "v67-demo"}, f"j2 payload persisted: {by_id[j2['id']]['payload']!r}")
    expect(by_id[j2["id"]]["permission_mode"] == "default" and float(by_id[j2["id"]]["max_cost_usd"]) == 0.5, "j2 mode/amount persisted")
    expect(by_id[j3["id"]]["enabled"] is False, "j3 pause persisted")
    expect(by_id[j3["id"]]["payload"].get("fail_on") == "none" and by_id[j3["id"]]["payload"].get("max_steps") == 2, "j3 payload persisted")
    expect(by_id[j3["id"]]["permission_mode"] == "auto" and by_id[j3["id"]]["job_type"] == "ci_review", "j3 fields persisted")
    expect(store2.list_job_runs(j1["id"]) == [], "deleted job runs still present")
    j2_runs = store2.list_job_runs(j2["id"])
    expect(len(j2_runs) == 1 and j2_runs[0]["status"] == "completed" and j2_runs[0]["id"] == r2["id"], "j2 run not persisted")
    expect(store2.list_job_runs(j3["id"]) == [], "j3 has unexpected runs")
    fresh = SessionStore(db)
    expect({j["id"] for j in fresh.list_scheduled_jobs()} == set(by_id), "fresh store job set differs")
    expect({j["id"]: j for j in fresh.list_scheduled_jobs()} == by_id, "fresh store job rows differ")
    with sqlite3.connect(str(db)) as conn:
        cols_jobs = {row[1] for row in conn.execute("PRAGMA table_info(scheduled_jobs)")}
        cols_runs = {row[1] for row in conn.execute("PRAGMA table_info(job_runs)")}
        fks = conn.execute("PRAGMA foreign_key_list(job_runs)").fetchall()
        count_j1 = conn.execute("SELECT COUNT(*) FROM job_runs WHERE job_id = ?", (j1["id"],)).fetchone()[0]
        count_all = conn.execute("SELECT COUNT(*) FROM job_runs").fetchone()[0]
    expected_job_cols = {
        "id",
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
        "created_at",
        "updated_at",
    }
    expected_run_cols = {
        "id",
        "job_id",
        "status",
        "started_at",
        "finished_at",
        "session_id",
        "exit_code",
        "total_tokens",
        "cost_usd",
        "summary",
        "error",
    }
    expect(expected_job_cols <= cols_jobs, f"scheduled_jobs missing columns: {sorted(expected_job_cols - cols_jobs)}")
    expect(expected_run_cols <= cols_runs, f"job_runs missing columns: {sorted(expected_run_cols - cols_runs)}")
    expect(
        any(str(fk[2]) == "scheduled_jobs" and str(fk[6]).upper() == "CASCADE" for fk in fks),
        f"job_runs FK cascade missing: {fks}",
    )
    expect(count_j1 == 0, f"deleted job j1 still has {count_j1} runs")
    expect(count_all == 1, f"job_runs table should hold exactly 1 run after delete, got {count_all}")
    return (
        "3 jobs created/updated/paused/deleted -> fresh SessionStore sees identical rows; deleted job runs=0; "
        "remaining run intact; DDL columns + FK ON DELETE CASCADE verified"
    )


def check_repo_binding() -> str:
    module_file = Path(forge_agent.__file__).resolve()
    expect(module_file.is_relative_to(REPO_ROOT), f"forge_agent loaded from {module_file}, expected under {REPO_ROOT}")
    sched_file = Path(sys.modules["forge_agent.core.scheduler"].__file__).resolve()
    expect(sched_file.is_relative_to(REPO_ROOT), f"scheduler module loaded from {sched_file}")
    server_file = Path(sys.modules["forge_agent.api.server"].__file__).resolve()
    expect(server_file.is_relative_to(REPO_ROOT), f"server module loaded from {server_file}")
    return f"forge_agent, scheduler and server modules all resolve under worktree {REPO_ROOT.name}"


def run_all_checks(*, skip_rest: bool, skip_cli: bool) -> None:
    run_check("runtime.repo_binding", "runtime", check_repo_binding)

    run_check("cron.valid_boundaries", "cron", check_cron_valid_boundaries)
    run_check("cron.matches_semantics", "cron", check_cron_matches_semantics)
    run_check("cron.inclusive_subminute", "cron", check_cron_inclusive_subminute)
    run_check("cron.invalid_matrix", "cron", check_cron_invalid_matrix)

    run_check("permission.turbo_matrix", "permission", check_permission_turbo_matrix)
    run_check("permission.ci_review_readonly_static", "permission", check_permission_ci_review_readonly_static)

    run_check("budget.matrix", "budget", lambda: run_async_check(_check_budget_matrix()))
    run_check("budget.blocked_zero_llm_factory_calls", "budget", lambda: run_async_check(_check_budget_factory_zero_calls()))
    run_check("budget.max_cost_single_run", "budget", lambda: run_async_check(_check_budget_max_cost_single_run()))

    run_check("overlap.same_instance", "overlap", lambda: run_async_check(_check_overlap_same_instance()))
    run_check("overlap.cross_instance", "overlap", lambda: run_async_check(_check_overlap_cross_instance()))

    run_check("recovery.orphans_on_start", "recovery", lambda: run_async_check(_check_recovery_orphans_on_start()))
    run_check("recovery.run_now_no_auto_recovery", "recovery", lambda: run_async_check(_check_recovery_run_now_no_auto_recovery()))
    run_check("lifecycle.due_job_auto_trigger", "lifecycle", lambda: run_async_check(_check_lifecycle_due_job_auto_trigger()))
    run_check("lifecycle.stop_cancels_inflight", "lifecycle", lambda: run_async_check(_check_lifecycle_stop_cancels_inflight()))
    run_check("lifecycle.start_stop_idempotent", "lifecycle", lambda: run_async_check(_check_lifecycle_start_stop_idempotent()))

    run_check("redaction.synthetic_sanity", "redaction", check_redaction_synthetic_sanity)
    run_check("redaction.stub_outcome", "redaction", lambda: run_async_check(_check_redaction_stub_outcome()))
    run_check("redaction.store_direct", "redaction", check_redaction_store_direct)
    run_check("redaction.exception_message", "redaction", lambda: run_async_check(_check_redaction_exception_message()))

    run_check("validation.name_workspace", "validation", check_validation_name_workspace)
    run_check("validation.payload_matrix", "validation", check_validation_payload_matrix)
    run_check("validation.amounts_defaults", "validation", check_validation_amounts_defaults)
    run_check("validation.update_and_unknown", "validation", lambda: run_async_check(_check_validation_update_and_unknown()))

    run_check("persistence.multi_job", "persistence", lambda: run_async_check(_check_persistence_multi_job()))

    rest_checks: list[tuple[str, Callable[[], str]]] = [
        ("rest.crud_lifecycle", check_rest_crud_lifecycle),
        ("rest.boundaries", check_rest_boundaries),
        ("rest.auth_guard", check_rest_auth_guard),
        ("rest.lifespan_scheduler", check_rest_lifespan_scheduler),
    ]
    if skip_rest:
        for name, _fn in rest_checks:
            skip(name, "rest", "--skip-rest")
    else:
        for name, fn in rest_checks:
            run_check(name, "rest", fn)

    cli_checks: list[tuple[str, Callable[[], str]]] = [
        ("cli.lifecycle", check_cli_lifecycle),
        ("cli.run_now_budget_blocked", check_cli_run_now_budget_blocked),
        ("cli.invalid_inputs", check_cli_invalid_inputs),
    ]
    if skip_cli:
        for name, _fn in cli_checks:
            skip(name, "cli", "--skip-cli")
    else:
        for name, fn in cli_checks:
            run_check(name, "cli", fn)


def main() -> int:
    global VERBOSE
    parser = argparse.ArgumentParser(description="ForgeAgent v0.67.0 scheduler security and reliability verification")
    parser.add_argument("--verbose", action="store_true", help="print details for every check and tracebacks on failure")
    parser.add_argument("--strict-p3", action="store_true", help="exit non-zero when observations are present")
    parser.add_argument("--skip-rest", action="store_true", help="skip REST / lifespan checks")
    parser.add_argument("--skip-cli", action="store_true", help="skip CLI subprocess checks")
    args = parser.parse_args()
    VERBOSE = bool(args.verbose)

    print("ForgeAgent v0.67.0 scheduler security verification", flush=True)
    print(f"repo={REPO_ROOT}", flush=True)
    print(f"python={sys.executable}", flush=True)
    print(f"temp root={TMP_ROOT}", flush=True)

    try:
        run_all_checks(skip_rest=bool(args.skip_rest), skip_cli=bool(args.skip_cli))
    finally:
        try:
            os.chdir(Path(tempfile.gettempdir()))
        except OSError:
            pass
        for _attempt in range(8):
            shutil.rmtree(TMP_ROOT, ignore_errors=True)
            if not TMP_ROOT.exists():
                break
            time.sleep(0.25)

    removed = not TMP_ROOT.exists()
    record("temp_root_removed", removed, f"removed {TMP_ROOT}" if removed else f"still present: {TMP_ROOT}", "cleanup")

    passed = sum(1 for _, _, ok, _ in RESULTS if ok)
    failed = sum(1 for _, _, ok, _ in RESULTS if not ok)
    print("-" * 78, flush=True)
    if OBSERVATIONS:
        print("OBSERVATIONS:", flush=True)
        for item in OBSERVATIONS:
            print(f"  - {item}", flush=True)
    else:
        print("OBSERVATIONS: none", flush=True)
    print(
        f"SUMMARY: {passed} passed, {failed} failed, {len(SKIPPED)} skipped, {len(OBSERVATIONS)} observations",
        flush=True,
    )
    if failed > 0:
        return 1
    if args.strict_p3 and OBSERVATIONS:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
