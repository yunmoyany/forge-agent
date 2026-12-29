"""Persistent autonomous scheduler and background job engine.

Zero external dependencies: a hand-written standard 5-field Cron parser plus a
SQLite-backed `JobScheduler` supporting `recipe`, `ci_review` and `prompt` jobs
with per-job overlap guard, single-run and daily budget circuit breakers,
orphan recovery, and redacted run history.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from forge_agent.config import Settings, get_settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.ci_gate import run_ci_review
from forge_agent.core.factory import assemble_harness
from forge_agent.core.modes import ModeRegistry
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.recipes import RecipeRegistry, run_recipe
from forge_agent.core.redaction import redact_text
from forge_agent.core.runtime_config import RuntimeLLMConfig, close_llm_clients
from forge_agent.sandbox import create_sandbox
from forge_agent.storage.store import SessionStore

SCHEDULER_PERMISSION_MODES = ("strict", "default", "auto")
JOB_TYPES = ("recipe", "ci_review", "prompt")
RUN_STATUSES = ("running", "completed", "failed", "budget_blocked", "skipped_overlap")

_LLM_ROLES = ("main", "explorer", "reviewer", "worker", "compactor")
_CI_FAIL_ON_LEVELS = frozenset({"critical", "high", "medium", "low", "none"})
_MAX_PAYLOAD_BYTES = 64 * 1024
_MAX_PROMPT_CHARS = 20000

_MONTH_NAMES = {
    "JAN": 1,
    "FEB": 2,
    "MAR": 3,
    "APR": 4,
    "MAY": 5,
    "JUN": 6,
    "JUL": 7,
    "AUG": 8,
    "SEP": 9,
    "OCT": 10,
    "NOV": 11,
    "DEC": 12,
}
_DOW_NAMES = {
    "SUN": 0,
    "MON": 1,
    "TUE": 2,
    "WED": 3,
    "THU": 4,
    "FRI": 5,
    "SAT": 6,
}
_CRON_FIELD_SPECS: tuple[tuple[str, int, int, dict[str, int] | None], ...] = (
    ("minute", 0, 59, None),
    ("hour", 0, 23, None),
    ("day-of-month", 1, 31, None),
    ("month", 1, 12, _MONTH_NAMES),
    ("day-of-week", 0, 7, _DOW_NAMES),
)


class SchedulerError(ValueError):
    """Base error for scheduler validation and lookup failures."""


class ScheduleValidationError(SchedulerError):
    """Raised when a cron expression, job config, or schedule value is invalid."""


class JobNotFoundError(SchedulerError):
    """Raised when a scheduled job does not exist."""


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return _to_utc(parsed)


class CronSchedule:
    """Standard 5-field Cron parser: minute hour day-of-month month day-of-week."""

    def __init__(self, expr: str) -> None:
        if not isinstance(expr, str):
            raise ScheduleValidationError("Cron expression must be a string.")
        raw = expr.strip()
        if not raw:
            raise ScheduleValidationError("Cron expression must not be empty.")
        fields = raw.split()
        if len(fields) != 5:
            raise ScheduleValidationError(
                f"Cron expression must have exactly 5 fields, got {len(fields)}."
            )
        self._raw_fields = tuple(fields)
        self.expr = " ".join(fields)
        parsed: list[tuple[int, ...]] = []
        for (field_name, min_v, max_v, names), field in zip(_CRON_FIELD_SPECS, fields):
            parsed.append(self._parse_field(field, field_name, min_v, max_v, names))
        self.minutes, self.hours, self.dom, self.months, self.dow = parsed
        self._minute_set = frozenset(self.minutes)
        self._hour_set = frozenset(self.hours)
        self._dom_set = frozenset(self.dom)
        self._month_set = frozenset(self.months)
        self._dow_set = frozenset(self.dow)
        # Standard Cron semantics: only a literal `*` counts as unrestricted for DOM/DOW.
        self._dom_restricted = fields[2] != "*"
        self._dow_restricted = fields[4] != "*"

    @classmethod
    def parse(cls, expr: str) -> "CronSchedule":
        return cls(expr)

    @staticmethod
    def _parse_field(
        raw: str,
        field_name: str,
        min_v: int,
        max_v: int,
        names: dict[str, int] | None,
    ) -> tuple[int, ...]:
        if not raw:
            raise ScheduleValidationError(f"Empty {field_name} field in cron expression.")

        def _parse_value(part: str, token: str) -> int:
            text = part.strip()
            if not text:
                raise ScheduleValidationError(
                    f"Invalid {field_name} token '{token}': missing range endpoint."
                )
            if names is not None:
                upper = text.upper()
                if upper in names:
                    return names[upper]
            if len(text) > 6:
                raise ScheduleValidationError(
                    f"Invalid {field_name} value (too many digits) in token '{token[:48]}'."
                )
            if not re.fullmatch(r"[0-9]+", text):
                raise ScheduleValidationError(
                    f"Invalid {field_name} value '{text[:48]}' in token '{token[:48]}'."
                )
            try:
                return int(text)
            except ValueError as exc:
                raise ScheduleValidationError(
                    f"Invalid {field_name} value '{text[:48]}' in token '{token[:48]}'."
                ) from exc

        values: set[int] = set()
        for token in raw.split(","):
            if not token:
                raise ScheduleValidationError(
                    f"Empty list item in {field_name} field '{raw}'."
                )
            has_slash = "/" in token
            step = 1
            base = token
            if has_slash:
                if token.count("/") != 1:
                    raise ScheduleValidationError(
                        f"Invalid step syntax in {field_name} token '{token}'."
                    )
                base, step_text = token.split("/", 1)
                if not base:
                    raise ScheduleValidationError(
                        f"Step must be a positive integer in {field_name} token '{token[:48]}'."
                    )
                if len(step_text) > 6:
                    raise ScheduleValidationError(
                        f"Step is too large in {field_name} token '{token[:48]}'."
                    )
                if not re.fullmatch(r"[0-9]+", step_text):
                    raise ScheduleValidationError(
                        f"Step must be a positive integer in {field_name} token '{token[:48]}'."
                    )
                try:
                    step = int(step_text)
                except ValueError as exc:
                    raise ScheduleValidationError(
                        f"Step must be a positive integer in {field_name} token '{token[:48]}'."
                    ) from exc
                if step <= 0 or step > max_v:
                    raise ScheduleValidationError(
                        f"Step must be between 1 and {max_v} in {field_name} "
                        f"token '{token[:48]}'."
                    )

            if base == "*":
                start, end = min_v, max_v
            elif "-" in base:
                if base.count("-") != 1:
                    raise ScheduleValidationError(
                        f"Invalid range syntax in {field_name} token '{token}'."
                    )
                start_text, end_text = base.split("-", 1)
                start = _parse_value(start_text, token)
                end = _parse_value(end_text, token)
                if start > end:
                    raise ScheduleValidationError(
                        f"Reverse range '{token}' is not allowed in {field_name} field."
                    )
            elif has_slash:
                start = _parse_value(base, token)
                end = max_v
            else:
                start = _parse_value(base, token)
                end = start

            if start < min_v or start > max_v or end < min_v or end > max_v:
                raise ScheduleValidationError(
                    f"Value out of range in {field_name} token '{token}' "
                    f"(allowed {min_v}-{max_v})."
                )
            for value in range(start, end + 1, step):
                values.add(value)

        if not values:
            raise ScheduleValidationError(f"{field_name} field resolved to no values.")
        if field_name == "day-of-week":
            values = {0 if value == 7 else value for value in values}
        return tuple(sorted(values))

    def _day_matches(self, dt: datetime) -> bool:
        dom_match = dt.day in self._dom_set
        cron_dow = (dt.weekday() + 1) % 7
        dow_match = cron_dow in self._dow_set
        if self._dom_restricted and self._dow_restricted:
            return dom_match or dow_match
        return dom_match and dow_match

    def matches(self, dt: datetime) -> bool:
        utc = _to_utc(dt)
        if utc.minute not in self._minute_set:
            return False
        if utc.hour not in self._hour_set:
            return False
        if utc.month not in self._month_set:
            return False
        return self._day_matches(utc)

    def next_run(self, after: datetime, *, inclusive: bool = False) -> datetime:
        after_utc = _to_utc(after)
        base = after_utc.replace(second=0, microsecond=0)
        # `inclusive=True` may only hit the current minute when `after` is exactly on a
        # minute boundary; sub-minute timestamps still advance to the next minute.
        if (not inclusive) or after_utc.second != 0 or after_utc.microsecond != 0:
            base = base + timedelta(minutes=1)
        max_year = base.year + 8
        candidate = base
        while candidate.year <= max_year:
            if candidate.month not in self._month_set:
                next_month = next((m for m in self.months if m > candidate.month), None)
                if next_month is not None:
                    candidate = datetime(
                        candidate.year, next_month, 1, 0, 0, tzinfo=timezone.utc
                    )
                else:
                    candidate = datetime(
                        candidate.year + 1, self.months[0], 1, 0, 0, tzinfo=timezone.utc
                    )
                continue
            if not self._day_matches(candidate):
                candidate = datetime(
                    candidate.year, candidate.month, candidate.day, 0, 0, tzinfo=timezone.utc
                ) + timedelta(days=1)
                continue
            if candidate.hour not in self._hour_set:
                next_hour = next((h for h in self.hours if h > candidate.hour), None)
                if next_hour is not None:
                    candidate = candidate.replace(hour=next_hour, minute=0)
                else:
                    candidate = datetime(
                        candidate.year, candidate.month, candidate.day, 0, 0,
                        tzinfo=timezone.utc,
                    ) + timedelta(days=1)
                continue
            if candidate.minute not in self._minute_set:
                next_minute = next((m for m in self.minutes if m > candidate.minute), None)
                if next_minute is not None:
                    candidate = candidate.replace(minute=next_minute)
                else:
                    candidate = candidate.replace(minute=0) + timedelta(hours=1)
                continue
            return candidate.replace(second=0, microsecond=0)
        raise ScheduleValidationError(
            f"Cron schedule '{self.expr}' has no occurrence within 8 years after "
            f"{base.isoformat()}."
        )


@dataclass(slots=True)
class JobRunOutcome:
    status: str  # completed | failed
    exit_code: int | None = None
    session_id: str | None = None
    total_tokens: int = 0
    cost_usd: float = 0.0
    summary: str = ""
    error: str = ""


def _validate_name(name: Any) -> str:
    if not isinstance(name, str):
        raise ScheduleValidationError("name must be a non-empty string (1..120 characters).")
    cleaned = name.strip()
    if not cleaned:
        raise ScheduleValidationError("name must not be empty.")
    if len(cleaned) > 120:
        raise ScheduleValidationError("name must be at most 120 characters.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ScheduleValidationError("name must not contain control characters.")
    return cleaned


def _validate_workspace(workspace: Any) -> Path:
    if not isinstance(workspace, (str, Path)):
        raise ScheduleValidationError("workspace must be a filesystem path string.")
    raw = str(workspace).strip()
    if not raw:
        raise ScheduleValidationError("workspace must not be empty.")
    try:
        resolved = Path(raw).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise ScheduleValidationError(f"Invalid workspace path '{raw}': {exc}") from exc
    if not resolved.exists() or not resolved.is_dir():
        raise ScheduleValidationError(
            f"workspace does not exist or is not a directory: '{resolved}'."
        )
    return resolved


def _validate_positive_amount(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScheduleValidationError(f"{field_name} must be a finite number greater than 0.")
    try:
        amount = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ScheduleValidationError(
            f"{field_name} must be a finite number greater than 0."
        ) from exc
    if not math.isfinite(amount) or amount <= 0:
        raise ScheduleValidationError(f"{field_name} must be a finite number greater than 0.")
    return amount


def _validate_permission_mode(value: Any) -> str:
    if not isinstance(value, str):
        raise ScheduleValidationError(
            f"permission_mode '{value}' is not allowed: scheduled jobs only permit "
            "strict, default, auto (turbo is forbidden)."
        )
    mode = value.strip().lower()
    if mode not in SCHEDULER_PERMISSION_MODES:
        raise ScheduleValidationError(
            f"permission_mode '{value}' is not allowed for scheduled jobs "
            "(turbo is forbidden; allowed: strict, default, auto)."
        )
    return mode


def _validate_payload(ws: Path, job_type: str, payload: Any) -> str:
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise ScheduleValidationError("payload must be a JSON object (dict).")
    try:
        payload_json = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ScheduleValidationError(f"payload is not JSON-serializable: {exc}") from exc
    if len(payload_json.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise ScheduleValidationError("payload exceeds the 64KB limit.")

    if job_type == "recipe":
        recipe = payload.get("recipe")
        if not isinstance(recipe, str) or not recipe.strip():
            raise ScheduleValidationError(
                "recipe job requires a non-empty string payload['recipe']."
            )
        params = payload.get("params")
        if params is not None:
            if not isinstance(params, dict):
                raise ScheduleValidationError("recipe payload['params'] must be a dict.")
            for key, value in params.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    raise ScheduleValidationError(
                        "recipe payload['params'] must map strings to strings."
                    )
        if RecipeRegistry(ws).get(recipe.strip()) is None:
            raise ScheduleValidationError(
                f"recipe '{recipe.strip()}' was not found in the workspace."
            )
    elif job_type == "prompt":
        prompt = payload.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ScheduleValidationError(
                "prompt job requires a non-empty string payload['prompt']."
            )
        if len(prompt) > _MAX_PROMPT_CHARS:
            raise ScheduleValidationError(
                f"payload['prompt'] must be at most {_MAX_PROMPT_CHARS} characters."
            )
        mode = payload.get("mode")
        if mode is not None and not isinstance(mode, str):
            raise ScheduleValidationError("prompt payload['mode'] must be a string.")
        read_only = payload.get("read_only")
        if read_only is not None and not isinstance(read_only, bool):
            raise ScheduleValidationError("prompt payload['read_only'] must be a boolean.")
    elif job_type == "ci_review":
        base = payload.get("base")
        if base is not None and not isinstance(base, str):
            raise ScheduleValidationError("ci_review payload['base'] must be a string.")
        fail_on = payload.get("fail_on", "high")
        if fail_on is None:
            fail_on = "high"
        if not isinstance(fail_on, str) or fail_on.strip().lower() not in _CI_FAIL_ON_LEVELS:
            raise ScheduleValidationError(
                "ci_review payload['fail_on'] must be one of: "
                "critical, high, medium, low, none."
            )
        focus = payload.get("focus", [])
        if focus is None:
            focus = []
        if not isinstance(focus, list) or not all(isinstance(item, str) for item in focus):
            raise ScheduleValidationError("ci_review payload['focus'] must be a list of strings.")
        instructions = payload.get("instructions")
        if instructions is not None and not isinstance(instructions, str):
            raise ScheduleValidationError("ci_review payload['instructions'] must be a string.")
        max_steps = payload.get("max_steps", 6)
        if max_steps is None:
            max_steps = 6
        if (
            isinstance(max_steps, bool)
            or not isinstance(max_steps, int)
            or not (2 <= max_steps <= 12)
        ):
            raise ScheduleValidationError(
                "ci_review payload['max_steps'] must be an integer between 2 and 12."
            )
    return payload_json


def _validate_job_config(
    *,
    name: Any,
    workspace: Any,
    cron_expr: Any,
    job_type: Any,
    payload: Any,
    enabled: Any,
    max_cost_usd: Any,
    daily_budget_usd: Any,
    permission_mode: Any,
) -> dict[str, Any]:
    clean_name = _validate_name(name)
    ws = _validate_workspace(workspace)
    if not isinstance(job_type, str) or job_type.strip().lower() not in JOB_TYPES:
        raise ScheduleValidationError(
            f"job_type must be one of: {', '.join(JOB_TYPES)}."
        )
    clean_job_type = job_type.strip().lower()
    cron = CronSchedule(cron_expr)
    payload_json = _validate_payload(ws, clean_job_type, payload)
    max_cost = _validate_positive_amount(max_cost_usd, "max_cost_usd")
    daily_budget = _validate_positive_amount(daily_budget_usd, "daily_budget_usd")
    clean_mode = _validate_permission_mode(permission_mode)
    return {
        "name": clean_name,
        "workspace": str(ws),
        "cron_expr": cron.expr,
        "job_type": clean_job_type,
        "payload_json": payload_json,
        "enabled": 1 if bool(enabled) else 0,
        "max_cost_usd": max_cost,
        "daily_budget_usd": daily_budget,
        "permission_mode": clean_mode,
    }


def _extract_job_payload(job: dict[str, Any]) -> dict[str, Any]:
    payload = job.get("payload")
    if isinstance(payload, dict):
        return payload
    raw = job.get("payload_json")
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            return parsed
    return {}


class JobScheduler:
    """SQLite-backed persistent scheduler with overlap guard and budget circuit breakers."""

    _UPDATABLE_JOB_FIELDS = frozenset(
        {
            "name",
            "cron_expr",
            "payload",
            "max_cost_usd",
            "daily_budget_usd",
            "permission_mode",
            "enabled",
        }
    )

    def __init__(
        self,
        store: SessionStore,
        *,
        settings: Settings | None = None,
        role_llm_factory: Callable[[Settings, str], Any] | None = None,
        tick_seconds: float = 1.0,
        job_timeout_s: float = 900.0,
        max_concurrent_jobs: int = 2,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self._settings = settings
        self._role_llm_factory = role_llm_factory
        self._tick_seconds = float(tick_seconds)
        self._job_timeout_s = float(job_timeout_s)
        self._max_concurrent_jobs = max(1, int(max_concurrent_jobs))
        self._now_fn = now_fn
        self._locks: dict[str, asyncio.Lock] = {}
        self._semaphores: dict[int, asyncio.Semaphore] = {}
        self._loop_task: asyncio.Task[Any] | None = None
        self._job_tasks: set[asyncio.Task[Any]] = set()
        self.recovered_on_start = 0

    # ------------------------------------------------------------------ time

    def _now(self) -> datetime:
        raw = self._now_fn() if self._now_fn is not None else datetime.now(timezone.utc)
        if not isinstance(raw, datetime):
            raise ScheduleValidationError("now_fn must return a datetime instance.")
        return _to_utc(raw)

    def _semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        key = id(loop)
        semaphore = self._semaphores.get(key)
        if semaphore is None:
            semaphore = asyncio.Semaphore(self._max_concurrent_jobs)
            self._semaphores[key] = semaphore
        return semaphore

    # ------------------------------------------------------------- CRUD sync

    def create_job(
        self,
        name: str,
        workspace: str | Path,
        cron_expr: str,
        job_type: str,
        payload: dict[str, Any] | None = None,
        *,
        enabled: bool = True,
        max_cost_usd: float = 0.25,
        daily_budget_usd: float = 1.0,
        permission_mode: str = "auto",
    ) -> dict[str, Any]:
        config = _validate_job_config(
            name=name,
            workspace=workspace,
            cron_expr=cron_expr,
            job_type=job_type,
            payload=payload,
            enabled=enabled,
            max_cost_usd=max_cost_usd,
            daily_budget_usd=daily_budget_usd,
            permission_mode=permission_mode,
        )
        now_dt = self._now()
        now_iso = now_dt.isoformat()
        next_run_at = CronSchedule(config["cron_expr"]).next_run(now_dt).isoformat()
        record = {
            "id": f"job_{uuid.uuid4().hex[:12]}",
            "name": config["name"],
            "workspace": config["workspace"],
            "cron_expr": config["cron_expr"],
            "job_type": config["job_type"],
            "payload_json": config["payload_json"],
            "enabled": config["enabled"],
            "max_cost_usd": config["max_cost_usd"],
            "daily_budget_usd": config["daily_budget_usd"],
            "permission_mode": config["permission_mode"],
            "next_run_at": next_run_at,
            "last_run_at": None,
            "last_status": None,
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        return self.store.create_scheduled_job(record)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        return self.store.get_scheduled_job(job_id)

    def list_jobs(self, enabled: bool | None = None) -> list[dict[str, Any]]:
        return self.store.list_scheduled_jobs(enabled=enabled)

    def update_job(self, job_id: str, **changes: Any) -> dict[str, Any]:
        unknown = sorted(set(changes) - self._UPDATABLE_JOB_FIELDS)
        if unknown:
            raise ScheduleValidationError(
                f"Unknown or immutable scheduled job field(s): {', '.join(unknown)}."
            )
        existing = self.store.get_scheduled_job(job_id)
        if existing is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        merged_payload = (
            changes["payload"] if "payload" in changes else _extract_job_payload(existing)
        )
        config = _validate_job_config(
            name=changes.get("name", existing.get("name")),
            workspace=existing.get("workspace"),
            cron_expr=changes.get("cron_expr", existing.get("cron_expr")),
            job_type=existing.get("job_type"),
            payload=merged_payload,
            enabled=changes.get("enabled", existing.get("enabled", True)),
            max_cost_usd=changes.get("max_cost_usd", existing.get("max_cost_usd")),
            daily_budget_usd=changes.get(
                "daily_budget_usd", existing.get("daily_budget_usd")
            ),
            permission_mode=changes.get(
                "permission_mode", existing.get("permission_mode")
            ),
        )
        now_dt = self._now()
        now_iso = now_dt.isoformat()
        fields: dict[str, Any] = {
            "name": config["name"],
            "cron_expr": config["cron_expr"],
            "payload_json": config["payload_json"],
            "enabled": config["enabled"],
            "max_cost_usd": config["max_cost_usd"],
            "daily_budget_usd": config["daily_budget_usd"],
            "permission_mode": config["permission_mode"],
            "updated_at": now_iso,
        }
        old_cron = str(existing.get("cron_expr") or "").strip()
        old_cron_norm = " ".join(old_cron.split()) if old_cron else ""
        old_enabled = bool(existing.get("enabled"))
        cron_changed = config["cron_expr"] != old_cron_norm
        enabled_transition = (not old_enabled) and bool(config["enabled"])
        if cron_changed or enabled_transition:
            fields["next_run_at"] = (
                CronSchedule(config["cron_expr"]).next_run(now_dt).isoformat()
            )
        updated = self.store.update_scheduled_job(job_id, fields)
        if updated is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        return updated

    def pause_job(self, job_id: str) -> dict[str, Any]:
        existing = self.store.get_scheduled_job(job_id)
        if existing is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        updated = self.store.update_scheduled_job(
            job_id, {"enabled": False, "updated_at": self._now().isoformat()}
        )
        if updated is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        return updated

    def resume_job(self, job_id: str) -> dict[str, Any]:
        existing = self.store.get_scheduled_job(job_id)
        if existing is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        now_dt = self._now()
        cron = CronSchedule(str(existing.get("cron_expr") or ""))
        next_run_at = cron.next_run(now_dt).isoformat()
        updated = self.store.update_scheduled_job(
            job_id,
            {
                "enabled": True,
                "next_run_at": next_run_at,
                "updated_at": now_dt.isoformat(),
            },
        )
        if updated is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        return updated

    def delete_job(self, job_id: str) -> bool:
        return bool(self.store.delete_scheduled_job(job_id))

    def list_runs(self, job_id: str, limit: int = 20) -> list[dict[str, Any]]:
        return self.store.list_job_runs(job_id, limit=limit)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        return self.store.get_job_run(run_id)

    def recover_orphaned_runs(self) -> int:
        finished_at = self._now().isoformat()
        count = self.store.mark_orphaned_job_runs_failed(
            error="interrupted_on_restart",
            finished_at=finished_at,
        )
        return int(count or 0)

    # --------------------------------------------------------- lifecycle loop

    async def start(self) -> None:
        if self._loop_task is not None and not self._loop_task.done():
            return
        self.recovered_on_start = self.recover_orphaned_runs()
        self._loop_task = asyncio.create_task(self._run_loop(), name="forge-scheduler-loop")

    async def stop(self) -> None:
        loop_task = self._loop_task
        self._loop_task = None
        tasks = list(self._job_tasks)
        if loop_task is not None and not loop_task.done():
            loop_task.cancel()
        for task in tasks:
            if not task.done():
                task.cancel()
        if loop_task is not None:
            try:
                await loop_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._job_tasks.clear()

    async def _run_loop(self) -> None:
        while True:
            try:
                await self._tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(max(0.0, self._tick_seconds))

    def _on_job_task_done(self, task: asyncio.Task[Any]) -> None:
        self._job_tasks.discard(task)
        if task.cancelled():
            return
        try:
            task.exception()
        except BaseException:
            pass

    async def _tick(self, now: datetime | None = None) -> None:
        now_dt = self._now() if now is None else _to_utc(now)
        try:
            jobs = self.store.list_scheduled_jobs(enabled=True)
        except Exception:
            return
        for job in jobs or []:
            if not isinstance(job, dict) or not job.get("enabled", True):
                continue
            job_id = str(job.get("id") or "").strip()
            if not job_id:
                continue
            due_at = _parse_iso_datetime(job.get("next_run_at"))
            if due_at is None:
                try:
                    repaired = CronSchedule(str(job.get("cron_expr") or "")).next_run(now_dt)
                    self.store.update_scheduled_job(
                        job_id, {"next_run_at": repaired.isoformat()}
                    )
                except Exception:
                    pass
                continue
            if due_at > now_dt:
                continue
            try:
                next_dt = CronSchedule(str(job.get("cron_expr") or "")).next_run(now_dt)
                self.store.update_scheduled_job(job_id, {"next_run_at": next_dt.isoformat()})
            except Exception:
                continue
            try:
                task = asyncio.create_task(
                    self._trigger(job_id, trigger="scheduled"),
                    name=f"forge-scheduled-job-{job_id}",
                )
            except Exception:
                continue
            self._job_tasks.add(task)
            task.add_done_callback(self._on_job_task_done)

    # -------------------------------------------------------------- triggering

    async def run_now(self, job_id: str) -> dict[str, Any]:
        if self.store.get_scheduled_job(job_id) is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        return await self._trigger(job_id, trigger="manual")

    def _record_overlap_run(self, job_id: str, now_dt: datetime) -> dict[str, Any]:
        now_iso = now_dt.isoformat()
        run_id = f"jr_{uuid.uuid4().hex[:12]}"
        summary = redact_text(
            "Skipped overlap: a previous run for this job is still running."
        )[:4000]
        self.store.create_job_run(
            {
                "id": run_id,
                "job_id": job_id,
                "status": "skipped_overlap",
                "started_at": now_iso,
                "finished_at": now_iso,
                "session_id": None,
                "exit_code": None,
                "total_tokens": 0,
                "cost_usd": 0.0,
                "summary": summary,
                "error": "",
            }
        )
        self.store.update_scheduled_job(
            job_id, {"last_status": "skipped_overlap", "last_run_at": now_iso}
        )
        return self.store.get_job_run(run_id) or {
            "id": run_id,
            "job_id": job_id,
            "status": "skipped_overlap",
            "started_at": now_iso,
            "finished_at": now_iso,
            "session_id": None,
            "exit_code": None,
            "total_tokens": 0,
            "cost_usd": 0.0,
            "summary": summary,
            "error": "",
        }

    def _record_budget_blocked_run(
        self, job_id: str, spent: float, budget: float, now_dt: datetime
    ) -> dict[str, Any]:
        now_iso = now_dt.isoformat()
        run_id = f"jr_{uuid.uuid4().hex[:12]}"
        summary = redact_text(
            f"Daily budget exceeded: spent ${spent:.6f} of ${budget:.6f} today; "
            "no LLM call was made."
        )[:4000]
        self.store.create_job_run(
            {
                "id": run_id,
                "job_id": job_id,
                "status": "budget_blocked",
                "started_at": now_iso,
                "finished_at": now_iso,
                "session_id": None,
                "exit_code": None,
                "total_tokens": 0,
                "cost_usd": 0.0,
                "summary": summary,
                "error": "daily_budget_exceeded",
            }
        )
        self.store.update_scheduled_job(
            job_id, {"last_status": "budget_blocked", "last_run_at": now_iso}
        )
        return self.store.get_job_run(run_id) or {
            "id": run_id,
            "job_id": job_id,
            "status": "budget_blocked",
            "started_at": now_iso,
            "finished_at": now_iso,
            "session_id": None,
            "exit_code": None,
            "total_tokens": 0,
            "cost_usd": 0.0,
            "summary": summary,
            "error": "daily_budget_exceeded",
        }

    async def _trigger(self, job_id: str, trigger: str = "scheduled") -> dict[str, Any]:
        job = self.store.get_scheduled_job(job_id)
        if job is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        lock = self._locks.setdefault(job_id, asyncio.Lock())
        if lock.locked() or self.store.has_running_job_run(job_id):
            return self._record_overlap_run(job_id, self._now())

        async with lock:
            if self.store.has_running_job_run(job_id):
                return self._record_overlap_run(job_id, self._now())
            now_dt = self._now()
            day_start = now_dt.replace(
                hour=0, minute=0, second=0, microsecond=0
            ).isoformat()
            try:
                spent = float(self.store.sum_job_cost_since(job_id, day_start) or 0.0)
            except (TypeError, ValueError):
                spent = 0.0
            budget = float(job.get("daily_budget_usd") or 0.0)
            if spent >= budget - 1e-12:
                return self._record_budget_blocked_run(job_id, spent, budget, now_dt)

            run_id = f"jr_{uuid.uuid4().hex[:12]}"
            started_iso = now_dt.isoformat()
            self.store.create_job_run(
                {
                    "id": run_id,
                    "job_id": job_id,
                    "status": "running",
                    "started_at": started_iso,
                    "finished_at": None,
                    "session_id": None,
                    "exit_code": None,
                    "total_tokens": 0,
                    "cost_usd": 0.0,
                    "summary": "",
                    "error": "",
                }
            )
            self.store.update_scheduled_job(job_id, {"last_run_at": started_iso})
            try:
                async with self._semaphore():
                    outcome = await self._execute_job(job, run_id)
                status = "completed" if outcome.status == "completed" else "failed"
                error_text = str(outcome.error or "")
                cost_usd = float(outcome.cost_usd or 0.0)
                if (
                    status == "completed"
                    and cost_usd > float(job.get("max_cost_usd") or 0.0) + 1e-12
                ):
                    status = "failed"
                    error_text = (
                        f"{error_text}; max_cost_usd_exceeded"
                        if error_text
                        else "max_cost_usd_exceeded"
                    )
                finished_iso = self._now().isoformat()
                updated_run = self.store.update_job_run(
                    run_id,
                    {
                        "status": status,
                        "finished_at": finished_iso,
                        "session_id": outcome.session_id,
                        "exit_code": outcome.exit_code,
                        "total_tokens": int(outcome.total_tokens or 0),
                        "cost_usd": cost_usd,
                        "summary": redact_text(str(outcome.summary or ""))[:4000],
                        "error": redact_text(error_text)[:2000],
                    },
                )
                self.store.update_scheduled_job(job_id, {"last_status": status})
                return self.store.get_job_run(run_id) or updated_run
            except asyncio.CancelledError:
                now_iso = self._now().isoformat()
                self.store.update_job_run(
                    run_id,
                    {
                        "status": "failed",
                        "finished_at": now_iso,
                        "error": "interrupted_on_shutdown",
                    },
                )
                self.store.update_scheduled_job(job_id, {"last_status": "failed"})
                raise
            except Exception as exc:
                now_iso = self._now().isoformat()
                err_text = redact_text(f"{type(exc).__name__}: {exc}")[:2000]
                updated_run = self.store.update_job_run(
                    run_id,
                    {
                        "status": "failed",
                        "finished_at": now_iso,
                        "error": err_text,
                    },
                )
                self.store.update_scheduled_job(job_id, {"last_status": "failed"})
                return self.store.get_job_run(run_id) or updated_run

    # -------------------------------------------------------------- execution

    def _build_role_clients(self, cfg: Settings) -> tuple[dict[str, Any], list[Any]]:
        if self._role_llm_factory is not None:
            clients = {role: self._role_llm_factory(cfg, role) for role in _LLM_ROLES}
            return clients, []
        llm_cfg = RuntimeLLMConfig(cfg)
        role_clients, owned = llm_cfg.build_role_clients(
            provider="openai",
            fallback_model=llm_cfg.effective_default_model(),
            provider_id=llm_cfg.effective_default_provider_id(),
        )
        clients = dict(role_clients)
        for role in _LLM_ROLES:
            if role not in clients:
                clients[role] = clients.get("main")
        return clients, list(owned)

    async def _execute_job(self, job: dict[str, Any], run_id: str) -> JobRunOutcome:
        source_cfg = self._settings if self._settings is not None else get_settings()
        cfg = source_cfg.model_copy(update={"forge_max_cost_usd": float(job["max_cost_usd"])})
        ws = Path(str(job.get("workspace") or ""))
        if not ws.is_dir():
            return JobRunOutcome(status="failed", error="workspace_missing")
        clients: dict[str, Any] = {}
        owned: list[Any] = []
        try:
            clients, owned = self._build_role_clients(cfg)
            payload = _extract_job_payload(job)
            job_type = str(job.get("job_type") or "").strip().lower()
            if job_type == "ci_review":
                return await self._execute_ci_review(payload, cfg, ws, clients)
            if job_type == "recipe":
                return await self._execute_recipe(job, payload, cfg, ws, clients)
            if job_type == "prompt":
                return await self._execute_prompt(job, payload, cfg, ws, clients, run_id)
            return JobRunOutcome(status="failed", error=f"unknown_job_type_{job_type}")
        finally:
            if owned:
                await close_llm_clients(owned)

    async def _execute_ci_review(
        self,
        payload: dict[str, Any],
        cfg: Settings,
        ws: Path,
        clients: dict[str, Any],
    ) -> JobRunOutcome:
        data_dir = cfg.resolved_db_path().parent
        outcome = await run_ci_review(
            workspace_root=ws,
            llm=clients.get("reviewer") or clients.get("main"),
            store=self.store,
            permission_store=PermissionRuleStore(data_dir / "permissions.json"),
            deny_data_dirs=(data_dir,),
            base=str(payload.get("base", "") or ""),
            fail_on=str(payload.get("fail_on", "high") or "high"),
            output_format="markdown",
            max_steps=int(payload.get("max_steps", 6) or 6),
            focus_paths=list(payload.get("focus") or []),
            instructions=str(payload.get("instructions", "") or ""),
        )
        review: dict[str, Any] = {}
        if isinstance(outcome.payload, dict):
            maybe_review = outcome.payload.get("review")
            if isinstance(maybe_review, dict):
                review = maybe_review
        try:
            total_tokens = int(review.get("total_tokens") or 0)
        except (TypeError, ValueError):
            total_tokens = 0
        try:
            cost_usd = float(review.get("estimated_cost_usd") or 0.0)
        except (TypeError, ValueError):
            cost_usd = 0.0
        exit_code = int(outcome.exit_code)
        status = "completed" if exit_code == 0 else "failed"
        error = "" if exit_code == 0 else f"ci_gate_exit_{exit_code}"
        session_id = review.get("session_id")
        try:
            from forge_agent.core.audit import record_audit_event

            payload_dict = outcome.payload if isinstance(outcome.payload, dict) else {}
            record_audit_event(
                self.store,
                event_type="ci_gate_result",
                actor="scheduler",
                session_id=str(session_id) if session_id else "",
                resource="ci_review",
                outcome="ok" if outcome.passed else "denied",
                detail={
                    "exit_code": exit_code,
                    "passed": bool(outcome.passed),
                    "fail_on": str(payload.get("fail_on", "high") or "high").lower(),
                    "base": str(payload.get("base", "") or ""),
                    "matching_findings_count": int(payload_dict.get("matching_findings_count") or 0),
                    "total_tokens": total_tokens,
                    "estimated_cost_usd": cost_usd,
                },
            )
        except Exception:
            pass
        return JobRunOutcome(
            status=status,
            exit_code=exit_code,
            session_id=str(session_id) if session_id else None,
            total_tokens=total_tokens,
            cost_usd=cost_usd,
            summary=str(outcome.rendered or ""),
            error=error,
        )

    async def _execute_recipe(
        self,
        job: dict[str, Any],
        payload: dict[str, Any],
        cfg: Settings,
        ws: Path,
        clients: dict[str, Any],
    ) -> JobRunOutcome:
        recipe_ref = str(payload.get("recipe") or "")
        spec = RecipeRegistry(ws).get(recipe_ref)
        if spec is None:
            return JobRunOutcome(status="failed", error="recipe_not_found")
        sb = create_sandbox(cfg.forge_sandbox_mode, str(ws), cfg.forge_docker_image)
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        res = await run_recipe(
            spec,
            params=params,
            cfg=cfg,
            llm=clients.get("main"),
            explorer_llm=clients.get("explorer"),
            reviewer_llm=clients.get("reviewer"),
            worker_llm=clients.get("worker"),
            compactor_llm=clients.get("compactor"),
            sandbox=sb,
            store=self.store,
            auto_approve=(str(job.get("permission_mode") or "") == "auto"),
        )
        status = "completed" if res.status == "completed" else "failed"
        exit_code = 0 if status == "completed" else 1
        step_outcomes = list(getattr(res, "step_outcomes", None) or [])
        answers = [
            str(getattr(step, "final_answer", "") or "").strip() for step in step_outcomes
        ]
        if answers and answers[-1]:
            summary = answers[-1]
        else:
            summary = "\n\n".join(answer for answer in answers if answer)
        session_id = getattr(res, "session_id", None)
        return JobRunOutcome(
            status=status,
            exit_code=exit_code,
            session_id=str(session_id) if session_id else None,
            total_tokens=int(getattr(res, "total_tokens", 0) or 0),
            cost_usd=float(getattr(res, "estimated_cost_usd", 0.0) or 0.0),
            summary=summary,
            error="" if status == "completed" else "recipe_failed",
        )

    async def _execute_prompt(
        self,
        job: dict[str, Any],
        payload: dict[str, Any],
        cfg: Settings,
        ws: Path,
        clients: dict[str, Any],
        run_id: str,
    ) -> JobRunOutcome:
        sb = create_sandbox(cfg.forge_sandbox_mode, str(ws), cfg.forge_docker_image)
        agent_mode = str(payload.get("mode") or "code")
        mode_obj = ModeRegistry(ws).get(agent_mode)
        plan_only = bool(payload.get("read_only")) or bool(
            getattr(mode_obj, "read_only", False)
        )
        main_llm = clients.get("main")
        session = self.store.create_session(
            workspace=str(ws),
            title=f"Schedule: {job.get('name', '')}"[:120],
            sandbox_mode=sb.mode,
            provider="openai",
            model=getattr(main_llm, "model", "") or cfg.forge_model,
        )
        harness, _skills = assemble_harness(
            cfg=cfg,
            llm=main_llm,
            explorer_llm=clients.get("explorer"),
            reviewer_llm=clients.get("reviewer"),
            worker_llm=clients.get("worker"),
            compactor_llm=clients.get("compactor"),
            sandbox=sb,
            store=self.store,
            approvals=ApprovalManager(store=self.store),
            require_approval_for_edits=(str(job.get("permission_mode") or "") != "auto"),
            plan_only=plan_only,
            agent_mode=agent_mode,
            permission_mode=str(job.get("permission_mode") or "default"),
            session_id=session["id"],
        )
        harness.max_cost_usd = float(job["max_cost_usd"])

        async def _deny(_req: dict[str, Any]) -> ApprovalResult:
            return ApprovalResult(
                approved=False,
                comment="Unattended scheduled job: interactive approval is unavailable.",
            )

        res = await asyncio.wait_for(
            harness.run(
                session_id=session["id"],
                user_input=str(payload.get("prompt") or ""),
                inline_approval_resolver=_deny,
                run_id=run_id,
            ),
            timeout=self._job_timeout_s,
        )
        status = "completed" if res.status == "completed" else "failed"
        exit_code = 0 if status == "completed" else 1
        return JobRunOutcome(
            status=status,
            exit_code=exit_code,
            session_id=session["id"],
            total_tokens=int(getattr(res, "total_tokens", 0) or 0),
            cost_usd=float(getattr(res, "estimated_cost_usd", 0.0) or 0.0),
            summary=str(getattr(res, "final_answer", "") or ""),
            error="" if status == "completed" else f"agent_run_{res.status}",
        )
