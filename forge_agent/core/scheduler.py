"""Persistent autonomous scheduler and background job engine.

Zero external dependencies: a hand-written standard 5-field Cron parser plus a
SQLite-backed `JobScheduler` supporting `recipe`, `ci_review` and `prompt` jobs
with per-job overlap guard, single-run and daily budget circuit breakers,
orphan recovery, and redacted run history.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import os
import re
import tempfile
import uuid
import weakref
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from forge_agent.config import Settings, get_settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.ci_gate import run_ci_review
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import estimate_llm_cost_usd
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


class WorkspaceNotAllowedError(ScheduleValidationError):
    """Raised when a workspace is outside the scheduler allowed roots."""


_LIVE_SCHEDULERS: "weakref.WeakSet[JobScheduler]" = weakref.WeakSet()


def _env_scheduler_allowed_roots(
    environ: Mapping[str, str] | None = None,
) -> tuple[bool, list[Path]]:
    env = os.environ if environ is None else environ
    raw = str(env.get("FORGE_SCHEDULER_ALLOWED_ROOTS", "") or "")
    if not raw.strip():
        return False, []
    roots: list[Path] = []
    for item in raw.split(os.pathsep):
        token = str(item or "").strip().strip('"')
        if not token:
            continue
        try:
            resolved = Path(token).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if resolved not in roots:
            roots.append(resolved)
    return True, roots


def resolve_scheduler_allowed_roots(
    *,
    settings: Settings | None = None,
    store: SessionStore | None = None,
    extra_roots: Iterable[str | Path] | None = None,
    environ: Mapping[str, str] | None = None,
) -> list[Path]:
    """Resolve the effective workspace allowlist roots.

    When ``FORGE_SCHEDULER_ALLOWED_ROOTS`` is non-empty it is the *exclusive*
    allowlist (extra/default roots are ignored). Otherwise the default roots
    are: current working directory, temp dir, plus any caller-supplied
    ``extra_roots`` (e.g. the configured default workspace). The DB parent
    directory is never trusted implicitly. Arbitrary session workspaces recorded
    in ``store.list_sessions()`` are NEVER trusted as allowlist roots (creating a
    session must not bypass the allowlist).
    """
    configured, env_roots = _env_scheduler_allowed_roots(environ)
    if configured:
        return env_roots
    roots: list[Path] = []

    def _add(raw: Any) -> None:
        if raw is None:
            return
        token = str(raw).strip()
        if not token:
            return
        try:
            resolved = Path(token).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            return
        if resolved not in roots:
            roots.append(resolved)

    _add(Path.cwd())
    _add(tempfile.gettempdir())
    for extra in extra_roots or []:
        _add(extra)
    return roots


def validate_scheduler_workspace(
    workspace: str | Path,
    *,
    settings: Settings | None = None,
    store: SessionStore | None = None,
    extra_roots: Iterable[str | Path] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path:
    """Validate a scheduler workspace path against the allowed roots.

    Reusable by v0.68 ``server.py:_validate_schedule_workspace``: catch
    :class:`WorkspaceNotAllowedError` for 403 and ``ScheduleValidationError``
    for 400. Paths are resolved before comparison (blocks ``..`` and symlink
    escapes; ``Path.is_relative_to`` blocks prefix-similar siblings).
    """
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
    roots = resolve_scheduler_allowed_roots(
        settings=settings,
        store=store,
        extra_roots=extra_roots,
        environ=environ,
    )
    if not any(resolved == root or resolved.is_relative_to(root) for root in roots):
        raise WorkspaceNotAllowedError(
            f"workspace '{resolved}' is outside the scheduler allowed roots."
        )
    return resolved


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


class _JobBudgetExceeded(Exception):
    """Internal signal raised by the scheduled ci_review budget wrapper."""

    def __init__(self, spent_usd: float, limit_usd: float) -> None:
        self.spent_usd = float(spent_usd)
        self.limit_usd = float(limit_usd)
        super().__init__(
            f"max_cost_usd_exceeded: ${self.spent_usd:.6f} > ${self.limit_usd:.6f}"
        )


class _BudgetedLLM:
    """Thin LLM proxy enforcing a cumulative USD budget across ReviewerSubagent calls."""

    def __init__(
        self,
        inner: Any,
        *,
        max_cost_usd: float = 0.0,
        usage_store: SessionStore | None = None,
    ) -> None:
        self._inner = inner
        self._usage_store = usage_store
        self.max_cost_usd = max(0.0, float(max_cost_usd or 0.0))
        self.spent_usd = 0.0
        self.total_tokens = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.cached_tokens = 0
        self.calls = 0
        self._accepts_prompt_cache_key = False
        complete = getattr(inner, "complete", None)
        if callable(complete):
            try:
                sig = inspect.signature(complete)
                self._accepts_prompt_cache_key = "prompt_cache_key" in sig.parameters or any(
                    param.kind == inspect.Parameter.VAR_KEYWORD
                    for param in sig.parameters.values()
                )
            except (TypeError, ValueError):
                self._accepts_prompt_cache_key = True

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def complete(
        self,
        messages: Any,
        tools: Any = None,
        prompt_cache_key: Any = None,
        **kwargs: Any,
    ) -> Any:
        call_kwargs: dict[str, Any] = {"messages": messages, "tools": tools}
        if prompt_cache_key is not None and self._accepts_prompt_cache_key:
            call_kwargs["prompt_cache_key"] = prompt_cache_key
        call_kwargs.update(kwargs)
        resp = await self._inner.complete(**call_kwargs)
        prompt = int(getattr(resp, "prompt_tokens", 0) or 0)
        completion = int(getattr(resp, "completion_tokens", 0) or 0)
        cached = int(getattr(resp, "cached_tokens", 0) or 0)
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.total_tokens += prompt + completion
        model = str(
            getattr(resp, "model", "")
            or getattr(self._inner, "model", "")
            or ""
        )
        endpoint = str(
            getattr(resp, "endpoint", "")
            or getattr(self._inner, "raw_base_url", "")
            or getattr(self._inner, "base_url", "")
            or ""
        )
        token_cost = 0.0
        if prompt or completion or cached:
            try:
                token_cost = float(
                    estimate_llm_cost_usd(
                        model,
                        prompt,
                        completion,
                        cached,
                        base_url=endpoint,
                    )
                    or 0.0
                )
            except Exception:
                token_cost = 0.0
        explicit_cost = 0.0
        for attr in ("estimated_cost_usd", "cost_usd"):
            try:
                candidate = float(getattr(resp, attr, 0.0) or 0.0)
            except (TypeError, ValueError, OverflowError):
                candidate = 0.0
            if math.isfinite(candidate) and candidate > explicit_cost:
                explicit_cost = candidate
        step_cost = max(token_cost, explicit_cost)
        recorded_cost = round(step_cost, 6) if math.isfinite(step_cost) else 0.0
        self.calls += 1
        self.cached_tokens += cached
        recorder = (
            getattr(self._usage_store, "record_external_usage", None)
            if self._usage_store is not None
            else None
        )
        if callable(recorder):
            try:
                raw_reported = getattr(resp, "has_cache_usage", None)
                if raw_reported is None:
                    raw_reported = cached > 0
                recorder(
                    kind="llm",
                    model=model or "unknown",
                    calls=1,
                    prompt_tokens=prompt,
                    completion_tokens=completion,
                    cached_tokens=cached,
                    cost_usd=recorded_cost,
                    price_revision="rates-v1",
                    created_at=datetime.now(timezone.utc).isoformat(),
                    cache_reported=bool(raw_reported),
                    cache_warm=bool(getattr(resp, "cache_warm", False)),
                )
            except Exception:
                pass
        if math.isfinite(step_cost) and step_cost > 0.0:
            self.spent_usd = round(self.spent_usd + step_cost, 6)
        if self.max_cost_usd > 0.0 and self.spent_usd > self.max_cost_usd + 1e-12:
            raise _JobBudgetExceeded(self.spent_usd, self.max_cost_usd)
        return resp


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


def _validate_workspace(
    workspace: Any,
    *,
    settings: Settings | None = None,
    store: SessionStore | None = None,
    extra_roots: Iterable[str | Path] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Path:
    return validate_scheduler_workspace(
        workspace,
        settings=settings,
        store=store,
        extra_roots=extra_roots,
        environ=environ,
    )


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
    settings: Settings | None = None,
    store: SessionStore | None = None,
    extra_roots: Iterable[str | Path] | None = None,
) -> dict[str, Any]:
    clean_name = _validate_name(name)
    ws = _validate_workspace(
        workspace,
        settings=settings,
        store=store,
        extra_roots=extra_roots,
    )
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
        default_workspace: str | Path | None = None,
        role_llm_factory: Callable[[Settings, str], Any] | None = None,
        tick_seconds: float = 1.0,
        job_timeout_s: float = 900.0,
        max_concurrent_jobs: int = 2,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self._settings = settings
        self.default_workspace = default_workspace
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
        self.owner_pid = os.getpid()
        self.instance_id = f"{self.owner_pid}-{uuid.uuid4().hex[:12]}"
        _LIVE_SCHEDULERS.add(self)

    def _default_extra_roots(
        self,
        extra_roots: Iterable[str | Path] | None = None,
    ) -> list[str | Path]:
        """Merge the scheduler's configured default workspace into extra roots."""
        merged: list[str | Path] = []
        if self.default_workspace is not None:
            merged.append(self.default_workspace)
        if extra_roots is not None:
            if isinstance(extra_roots, (str, Path)):
                merged.append(extra_roots)
            else:
                merged.extend(extra_roots)
        return merged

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
            settings=self._settings,
            store=self.store,
            extra_roots=self._default_extra_roots(),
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
        jobs = self.store.list_scheduled_jobs(enabled=enabled)
        latest: dict[str, dict[str, Any]] = {}
        if jobs:
            bulk = getattr(self.store, "get_latest_job_runs", None)
            if callable(bulk):
                try:
                    latest = bulk([str(job.get("id") or "") for job in jobs]) or {}
                except Exception:
                    latest = {}
        for job in jobs:
            job_id = str(job.get("id") or "")
            job["last_run"] = latest.get(job_id)
        return jobs

    def list_jobs_with_last_run(self, enabled: bool | None = None) -> list[dict[str, Any]]:
        """Alias for v0.68 GET /api/schedules; ``list_jobs`` already attaches ``last_run``."""
        return self.list_jobs(enabled=enabled)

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
            settings=self._settings,
            store=self.store,
            extra_roots=self._default_extra_roots(),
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
        live_instances = {
            inst.instance_id
            for inst in list(_LIVE_SCHEDULERS)
            if inst is not self and getattr(inst, "instance_id", "")
        }
        try:
            count = self.store.mark_orphaned_job_runs_failed(
                error="interrupted_on_restart",
                finished_at=finished_at,
                owner_pid=self.owner_pid,
                owner_instance=self.instance_id,
                live_instances=live_instances,
            )
        except TypeError:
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

    def _record_tenant_quota_blocked_run(
        self, job_id: str, spent: float, quota: float, now_dt: datetime
    ) -> dict[str, Any]:
        now_iso = now_dt.isoformat()
        run_id = f"jr_{uuid.uuid4().hex[:12]}"
        summary = redact_text(
            f"Tenant daily cost quota exceeded: spent ${spent:.6f} of ${quota:.6f} today; "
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
                "error": "tenant_daily_quota_exceeded",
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
            "error": "tenant_daily_quota_exceeded",
        }

    def _record_invalid_mode_run(self, job_id: str, now_dt: datetime) -> dict[str, Any]:
        now_iso = now_dt.isoformat()
        run_id = f"jr_{uuid.uuid4().hex[:12]}"
        summary = redact_text(
            "Rejected scheduled job with invalid permission_mode; no LLM call was made."
        )[:4000]
        self.store.create_job_run(
            {
                "id": run_id,
                "job_id": job_id,
                "status": "failed",
                "started_at": now_iso,
                "finished_at": now_iso,
                "session_id": None,
                "exit_code": None,
                "total_tokens": 0,
                "cost_usd": 0.0,
                "summary": summary,
                "error": "invalid_permission_mode",
            }
        )
        self.store.update_scheduled_job(
            job_id, {"last_status": "failed", "last_run_at": now_iso}
        )
        return self.store.get_job_run(run_id) or {
            "id": run_id,
            "job_id": job_id,
            "status": "failed",
            "started_at": now_iso,
            "finished_at": now_iso,
            "session_id": None,
            "exit_code": None,
            "total_tokens": 0,
            "cost_usd": 0.0,
            "summary": summary,
            "error": "invalid_permission_mode",
        }

    async def _trigger(self, job_id: str, trigger: str = "scheduled") -> dict[str, Any]:
        job = self.store.get_scheduled_job(job_id)
        if job is None:
            raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
        lock = self._locks.setdefault(job_id, asyncio.Lock())
        if lock.locked():
            return self._record_overlap_run(job_id, self._now())

        async with lock:
            now_dt = self._now()
            day_start = now_dt.replace(
                hour=0, minute=0, second=0, microsecond=0
            ).isoformat()
            source_cfg = self._settings if self._settings is not None else get_settings()
            try:
                tenant_quota = float(
                    getattr(source_cfg, "forge_tenant_daily_cost_usd", 0.0) or 0.0
                )
            except (TypeError, ValueError, OverflowError):
                tenant_quota = 0.0
            if not math.isfinite(tenant_quota) or tenant_quota < 0.0:
                tenant_quota = 0.0
            run_id = f"jr_{uuid.uuid4().hex[:12]}"
            started_iso = now_dt.isoformat()
            claim = self.store.claim_job_run(
                job_id,
                run_id=run_id,
                started_at=started_iso,
                owner_pid=self.owner_pid,
                owner_instance=self.instance_id,
                day_start=day_start,
                tenant_daily_cost_usd=tenant_quota,
            )
            claim_status = str(claim.get("status") or "")
            if claim_status == "overlap":
                return self._record_overlap_run(job_id, now_dt)
            if claim_status == "budget_blocked":
                return self._record_budget_blocked_run(
                    job_id,
                    float(claim.get("spent") or 0.0),
                    float(claim.get("budget") or job.get("daily_budget_usd") or 0.0),
                    now_dt,
                )
            if claim_status == "tenant_quota_blocked":
                return self._record_tenant_quota_blocked_run(
                    job_id,
                    float(claim.get("tenant_spent") or 0.0),
                    float(claim.get("tenant_quota") or tenant_quota),
                    now_dt,
                )
            if claim_status == "invalid_permission_mode":
                return self._record_invalid_mode_run(job_id, now_dt)
            if claim_status == "not_found":
                raise JobNotFoundError(f"Scheduled job '{job_id}' not found.")
            if claim_status != "claimed":
                raise SchedulerError(
                    f"Unexpected scheduler claim status: {redact_text(claim_status)[:80]}"
                )
            try:
                async with self._semaphore():
                    outcome = await asyncio.wait_for(
                        self._execute_job(job, run_id),
                        timeout=self._job_timeout_s,
                    )
                status = "completed" if outcome.status == "completed" else "failed"
                error_text = str(outcome.error or "")
                cost_usd = float(outcome.cost_usd or 0.0)
                if cost_usd > float(job.get("max_cost_usd") or 0.0) + 1e-12:
                    status = "failed"
                    if "max_cost_usd_exceeded" not in error_text:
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
            except TimeoutError:
                now_iso = self._now().isoformat()
                err_text = redact_text(
                    f"TimeoutError: job exceeded {self._job_timeout_s}s timeout"
                )[:2000]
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
        try:
            permission_mode = _validate_permission_mode(job.get("permission_mode"))
        except ScheduleValidationError:
            return JobRunOutcome(status="failed", error="invalid_permission_mode")
        try:
            ws = validate_scheduler_workspace(
                str(job.get("workspace") or ""),
                settings=self._settings,
                store=self.store,
                extra_roots=self._default_extra_roots(),
            )
        except WorkspaceNotAllowedError:
            return JobRunOutcome(status="failed", error="workspace_not_allowed")
        except ScheduleValidationError:
            return JobRunOutcome(status="failed", error="workspace_missing")
        cfg = source_cfg.model_copy(
            update={
                "forge_max_cost_usd": float(job.get("max_cost_usd") or 0.0),
                "forge_permission_mode": permission_mode,
            }
        )

        async def _dispatch() -> JobRunOutcome:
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

        return await asyncio.wait_for(_dispatch(), timeout=self._job_timeout_s)

    @staticmethod
    async def _release_sandbox(sandbox: Any) -> None:
        """Release Docker/warm sandbox resources even on timeout/exception paths."""
        if sandbox is None:
            return
        close_fn = getattr(sandbox, "close", None)
        if not callable(close_fn):
            close_fn = getattr(sandbox, "aclose", None)
        if not callable(close_fn):
            return
        try:
            result = close_fn()
            if inspect.isawaitable(result):
                await result
        except Exception:
            pass

    async def _execute_ci_review(
        self,
        payload: dict[str, Any],
        cfg: Settings,
        ws: Path,
        clients: dict[str, Any],
    ) -> JobRunOutcome:
        data_dir = cfg.resolved_db_path().parent
        max_cost_usd = float(getattr(cfg, "forge_max_cost_usd", 0.0) or 0.0)
        budgeted_llm = _BudgetedLLM(
            clients.get("reviewer") or clients.get("main"),
            max_cost_usd=max_cost_usd,
            usage_store=self.store,
        )
        try:
            outcome = await run_ci_review(
                workspace_root=ws,
                llm=budgeted_llm,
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
        except _JobBudgetExceeded:
            return JobRunOutcome(
                status="failed",
                exit_code=1,
                session_id=None,
                total_tokens=budgeted_llm.total_tokens,
                cost_usd=budgeted_llm.spent_usd,
                summary="",
                error="max_cost_usd_exceeded",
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
        total_tokens = max(total_tokens, int(budgeted_llm.total_tokens))
        cost_usd = max(cost_usd, float(budgeted_llm.spent_usd))
        exit_code = int(outcome.exit_code)
        status = "completed" if exit_code == 0 else "failed"
        error = "" if exit_code == 0 else f"ci_gate_exit_{exit_code}"
        if max_cost_usd > 0.0 and cost_usd > max_cost_usd + 1e-12:
            status = "failed"
            error = "max_cost_usd_exceeded"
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
        try:
            permission_mode = _validate_permission_mode(job.get("permission_mode"))
        except ScheduleValidationError:
            return JobRunOutcome(status="failed", error="invalid_permission_mode")
        recipe_ref = str(payload.get("recipe") or "")
        spec = RecipeRegistry(ws).get(recipe_ref)
        if spec is None:
            return JobRunOutcome(status="failed", error="recipe_not_found")
        sb = create_sandbox(cfg.forge_sandbox_mode, str(ws), cfg.forge_docker_image)
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            params = {}
        try:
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
                permission_mode=permission_mode,
                max_cost_usd=float(job.get("max_cost_usd") or 0.0),
            )
        finally:
            await self._release_sandbox(sb)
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
        cost_usd = float(getattr(res, "estimated_cost_usd", 0.0) or 0.0)
        max_cost_usd = float(job.get("max_cost_usd") or 0.0)
        raw_error = str(getattr(res, "error", "") or "")
        error = ""
        if status != "completed":
            if raw_error == "max_cost_usd_exceeded" or (
                max_cost_usd > 0.0 and cost_usd > max_cost_usd + 1e-12
            ):
                error = "max_cost_usd_exceeded"
            elif raw_error:
                error = raw_error
            else:
                error = "recipe_failed"
        elif max_cost_usd > 0.0 and cost_usd > max_cost_usd + 1e-12:
            status = "failed"
            exit_code = 1
            error = "max_cost_usd_exceeded"
        return JobRunOutcome(
            status=status,
            exit_code=exit_code,
            session_id=str(session_id) if session_id else None,
            total_tokens=int(getattr(res, "total_tokens", 0) or 0),
            cost_usd=cost_usd,
            summary=summary,
            error=error,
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
        try:
            permission_mode = _validate_permission_mode(job.get("permission_mode"))
        except ScheduleValidationError:
            return JobRunOutcome(status="failed", error="invalid_permission_mode")
        sb = create_sandbox(cfg.forge_sandbox_mode, str(ws), cfg.forge_docker_image)
        try:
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
                require_approval_for_edits=(permission_mode != "auto"),
                plan_only=plan_only,
                agent_mode=agent_mode,
                permission_mode=permission_mode,
                session_id=session["id"],
            )
            harness.max_cost_usd = float(job.get("max_cost_usd") or 0.0)

            async def _deny(_req: dict[str, Any]) -> ApprovalResult:
                return ApprovalResult(
                    approved=False,
                    comment="Unattended scheduled job: interactive approval is unavailable.",
                )

            res = await harness.run(
                session_id=session["id"],
                user_input=str(payload.get("prompt") or ""),
                inline_approval_resolver=_deny,
                run_id=run_id,
            )
        finally:
            await self._release_sandbox(sb)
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
