"""Phase 4 + v0.7 + v0.28: Multi-model intelligent router with smart error classification,
exponential backoff (Retry-After aware), immediate non-retryable failover, and circuit breaker.
"""

from __future__ import annotations

import asyncio
import inspect
import random
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Awaitable, Callable, Literal

from forge_agent.core.llm import DeltaCallback, LLMClient, LLMResponse, is_context_overflow_error

ErrorCategory = Literal["overflow", "non_retryable", "retryable"]

_NON_RETRYABLE_STATUS_CODES = {400, 401, 402, 403, 404, 413, 422}
_CLIENT_SCHEMA_STATUS_CODES = {400, 413, 422}
_NON_RETRYABLE_PATTERNS = (
    "insufficient balance",
    "insufficient_quota",
    "invalid_api_key",
    "invalid api key",
    "incorrect api key",
    "authentication failed",
    "unauthorized",
    "model_not_found",
    "does not exist",
    "permission denied",
    "unprocessable entity",
    "invalid_request_error",
    "400 bad request",
    "error code: 400",
    "error code: 401",
    "error code: 402",
    "error code: 403",
    "error code: 404",
    "error code: 413",
    "error code: 422",
)
_CLIENT_SCHEMA_PATTERNS = (
    "unprocessable entity",
    "invalid_request_error",
    "400 bad request",
    "error code: 400",
    "error code: 413",
    "error code: 422",
)
_RETRY_AFTER_RE = re.compile(r"retry[- ]after[:=\s]+(\d+(?:\.\d+)?)", re.IGNORECASE)
_MAX_BACKOFF_SEC = 15.0


def _extract_status_code(exc: BaseException) -> int | None:
    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int):
        return status_code
    resp = getattr(exc, "response", None)
    resp_code = getattr(resp, "status_code", None) if resp is not None else None
    return resp_code if isinstance(resp_code, int) else None


def _is_client_schema_error(exc: BaseException) -> bool:
    status_code = _extract_status_code(exc)
    if status_code in _CLIENT_SCHEMA_STATUS_CODES:
        return True
    if status_code in {401, 402, 403, 404}:
        return False
    msg = str(exc).lower()
    return any(pat in msg for pat in _CLIENT_SCHEMA_PATTERNS)


def _parse_retry_after(raw: Any) -> float | None:
    """Parse numeric seconds or RFC 7231 HTTP-date Retry-After header values."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return max(0.0, min(_MAX_BACKOFF_SEC, float(raw)))
    raw_str = str(raw).strip()
    if not raw_str:
        return None
    try:
        return max(0.0, min(_MAX_BACKOFF_SEC, float(raw_str)))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw_str)
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(_MAX_BACKOFF_SEC, delta))
    except (TypeError, ValueError, OverflowError):
        return None


def classify_llm_error(exc: BaseException) -> tuple[ErrorCategory, float | None]:
    """Classify an LLM exception into overflow / non_retryable / retryable and optional Retry-After seconds.

    - `overflow`: context-window limit hit; must NOT retry or trip circuit breaker so AgentHarness can compact & recover.
    - `non_retryable`: auth/billing/missing-model (401/402/403/404) or non-overflow client schema errors (400/413/422);
      skip sleep+retry on the same provider and fail over immediately.
    - `retryable`: transient rate limit (429), 5xx, network timeout; retry with backoff (respecting Retry-After).
    """
    if is_context_overflow_error(exc):
        return "overflow", None

    status_code = _extract_status_code(exc)
    if status_code is not None and status_code in _NON_RETRYABLE_STATUS_CODES:
        return "non_retryable", None

    msg = str(exc).lower()
    if any(pat in msg for pat in _NON_RETRYABLE_PATTERNS):
        return "non_retryable", None

    # Extract Retry-After from httpx/openai response headers (numeric or RFC 7231 HTTP-date) or message
    retry_after: float | None = None
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        raw_ra = headers.get("retry-after")
        if raw_ra is None:
            raw_ra = headers.get("Retry-After")
        if raw_ra is None and isinstance(headers, dict):
            for k, v in headers.items():
                if str(k).lower() == "retry-after":
                    raw_ra = v
                    break
        retry_after = _parse_retry_after(raw_ra)
    if retry_after is None:
        m = _RETRY_AFTER_RE.search(str(exc))
        if m:
            retry_after = _parse_retry_after(m.group(1))

    return "retryable", retry_after


@dataclass(slots=True)
class RoutingStats:
    total_calls: int = 0
    retries: int = 0
    failovers: int = 0
    circuit_trips: int = 0
    circuit_skipped: int = 0
    fast_failovers: int = 0
    errors_by_model: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_calls": self.total_calls,
            "retries": self.retries,
            "failovers": self.failovers,
            "circuit_trips": self.circuit_trips,
            "circuit_skipped": self.circuit_skipped,
            "fast_failovers": self.fast_failovers,
            "errors_by_model": dict(self.errors_by_model),
        }


class ModelRouterClient:
    """Wraps a primary LLMClient and ordered fallbacks with retries, failover, and per-provider circuit breaker."""

    def __init__(
        self,
        primary: LLMClient,
        fallbacks: list[LLMClient] | None = None,
        max_retries_per_provider: int = 1,
        base_backoff_sec: float = 0.4,
        circuit_failure_threshold: int = 3,
        circuit_cooldown_sec: float = 30.0,
    ) -> None:
        self.clients: list[LLMClient] = [primary, *(fallbacks or [])]
        self.model: str = primary.model
        self.base_url: str = str(getattr(primary, "raw_base_url", "") or getattr(primary, "base_url", "") or "")
        self.raw_base_url: str = self.base_url
        self._api_key: str = str(getattr(primary, "_api_key", "") or getattr(primary, "api_key", "") or "")
        self.last_base_url: str = self.base_url
        self.last_error_model: str = ""
        self.last_error_base_url: str = ""
        self.max_retries_per_provider = max(0, max_retries_per_provider)
        self.base_backoff_sec = base_backoff_sec
        self.circuit_failure_threshold = max(1, circuit_failure_threshold)
        self.circuit_cooldown_sec = max(0.0, circuit_cooldown_sec)
        self.stats = RoutingStats()
        # Track consecutive failures & open-until timestamp per client index
        self._consecutive_failures: dict[int, int] = {}
        self._open_until: dict[int, float] = {}

    async def aclose(self) -> None:
        """Close all wrapped primary/fallback LLM client connection pools cleanly."""
        for client in self.clients:
            closer = getattr(client, "aclose", None)
            if callable(closer):
                try:
                    await closer()
                except Exception:
                    pass

    def _is_circuit_open(self, idx: int, now: float) -> bool:
        open_until = self._open_until.get(idx, 0.0)
        return open_until > now

    def _record_success(self, idx: int) -> None:
        self._consecutive_failures[idx] = 0
        self._open_until.pop(idx, None)

    def _record_failure(self, idx: int, now: float, *, force_open: bool = False) -> None:
        fails = self._consecutive_failures.get(idx, 0) + 1
        self._consecutive_failures[idx] = fails
        if force_open or fails >= self.circuit_failure_threshold:
            if not self._is_circuit_open(idx, now):
                self.stats.circuit_trips += 1
            self._open_until[idx] = now + self.circuit_cooldown_sec

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
        on_reasoning_delta: DeltaCallback | None = None,
        on_stream_reset: Callable[[], Awaitable[None]] | None = None,
        max_tokens: int | None = None,
        prompt_cache_key: str | None = None,
    ) -> LLMResponse:
        self.stats.total_calls += 1
        self.last_error_model = ""
        self.last_error_base_url = ""
        last_exc: Exception | None = None
        init_now = time.monotonic()

        # Skip providers whose circuit breaker is open unless ALL providers are open (emergency probe).
        all_open = all(self._is_circuit_open(i, init_now) for i in range(len(self.clients)))

        streamed = False

        def track(callback: DeltaCallback | None) -> DeltaCallback | None:
            if callback is None:
                return None

            async def forward(chunk: str) -> None:
                nonlocal streamed
                streamed = True
                await callback(chunk)

            return forward

        for idx, client in enumerate(self.clients):
            now = time.monotonic()
            if not all_open and self._is_circuit_open(idx, now):
                self.stats.circuit_skipped += 1
                continue

            for attempt in range(self.max_retries_per_provider + 1):
                try:
                    sig = inspect.signature(client.complete)
                    call_kwargs: dict[str, Any] = {
                        "messages": messages,
                        "tools": tools,
                        "on_delta": track(on_delta),
                    }
                    if "on_reasoning_delta" in sig.parameters:
                        call_kwargs["on_reasoning_delta"] = track(on_reasoning_delta)
                    if max_tokens is not None and "max_tokens" in sig.parameters:
                        call_kwargs["max_tokens"] = max_tokens
                    if prompt_cache_key is not None and "prompt_cache_key" in sig.parameters:
                        call_kwargs["prompt_cache_key"] = prompt_cache_key
                    resp = await client.complete(**call_kwargs)
                    self._record_success(idx)
                    serving_model = str(getattr(resp, "model", "") or getattr(client, "model", "") or "")
                    if serving_model:
                        # Keep `model` consistent with `raw_base_url`/`_api_key` after failover.
                        self.model = serving_model
                    client_ep = str(getattr(client, "raw_base_url", "") or getattr(client, "base_url", "") or "")
                    if not getattr(resp, "endpoint", "") and client_ep:
                        resp.endpoint = client_ep
                    self.last_base_url = getattr(resp, "endpoint", "") or client_ep
                    if self.last_base_url:
                        self.raw_base_url = self.last_base_url
                    client_key = str(getattr(client, "_api_key", "") or getattr(client, "api_key", "") or "")
                    if client_key:
                        self._api_key = client_key
                    if idx > 0:
                        self.stats.failovers += 1
                    return resp
                except Exception as exc:
                    self.last_error_model = str(getattr(client, "model", "") or "")
                    self.last_error_base_url = str(
                        getattr(client, "raw_base_url", "") or getattr(client, "base_url", "") or ""
                    )
                    category, retry_after = classify_llm_error(exc)
                    if streamed:
                        if on_stream_reset is None:
                            # A consumer without rollback cannot safely concatenate attempts,
                            # but non-overflow mid-stream failures must still update circuit state.
                            if category != "overflow":
                                self.stats.errors_by_model[client.model] = (
                                    self.stats.errors_by_model.get(client.model, 0) + 1
                                )
                                self._record_failure(
                                    idx,
                                    time.monotonic(),
                                    force_open=(category == "non_retryable" and not _is_client_schema_error(exc)),
                                )
                            raise
                        await on_stream_reset()
                        streamed = False
                    # Context-window overflow must propagate immediately to AgentHarness for compaction recovery
                    # without wasting retries or poisoning the provider's circuit breaker.
                    if category == "overflow":
                        raise

                    last_exc = exc
                    self.stats.errors_by_model[client.model] = (
                        self.stats.errors_by_model.get(client.model, 0) + 1
                    )
                    if category == "non_retryable":
                        # 401/402/403/404: open this provider's circuit immediately and fail over without sleeping.
                        # Non-overflow 400/413/422: skip same-provider retries without force-tripping the circuit.
                        self._record_failure(
                            idx,
                            time.monotonic(),
                            force_open=not _is_client_schema_error(exc),
                        )
                        self.stats.fast_failovers += 1
                        break

                    self._record_failure(idx, time.monotonic())
                    if attempt < self.max_retries_per_provider and not self._is_circuit_open(
                        idx, time.monotonic()
                    ):
                        self.stats.retries += 1
                        if retry_after is not None:
                            delay = retry_after
                        else:
                            base_delay = self.base_backoff_sec * (2**attempt)
                            delay = (
                                min(_MAX_BACKOFF_SEC, base_delay * random.uniform(0.75, 1.25))
                                if base_delay > 0
                                else 0.0
                            )
                        await asyncio.sleep(delay)

        if last_exc is None:
            raise RuntimeError(f"All {len(self.clients)} LLM providers failed without an error detail.")
        raise RuntimeError(
            f"All {len(self.clients)} LLM providers failed. Last error: {type(last_exc).__name__}: {last_exc}"
        ) from last_exc
