"""Phase 4 + v0.7 + v0.28: Multi-model intelligent router with smart error classification,
exponential backoff (Retry-After aware), immediate non-retryable failover, and circuit breaker.
"""

from __future__ import annotations

import asyncio
import inspect
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal

from forge_agent.core.llm import DeltaCallback, LLMClient, LLMResponse, is_context_overflow_error

ErrorCategory = Literal["overflow", "non_retryable", "retryable"]

_NON_RETRYABLE_STATUS_CODES = {401, 402, 403, 404}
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
    "error code: 401",
    "error code: 402",
    "error code: 403",
    "error code: 404",
)
_RETRY_AFTER_RE = re.compile(r"retry[- ]after[:=\s]+(\d+(?:\.\d+)?)", re.IGNORECASE)


def classify_llm_error(exc: BaseException) -> tuple[ErrorCategory, float | None]:
    """Classify an LLM exception into overflow / non_retryable / retryable and optional Retry-After seconds.

    - `overflow`: context-window limit hit; must NOT retry or trip circuit breaker so AgentHarness can compact & recover.
    - `non_retryable`: auth/billing/missing-model (401/402/403/404); skip sleep+retry and fail over immediately.
    - `retryable`: transient rate limit (429), 5xx, network timeout; retry with backoff (respecting Retry-After).
    """
    if is_context_overflow_error(exc):
        return "overflow", None

    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and status_code in _NON_RETRYABLE_STATUS_CODES:
        return "non_retryable", None

    msg = str(exc).lower()
    if any(pat in msg for pat in _NON_RETRYABLE_PATTERNS):
        return "non_retryable", None

    # Extract Retry-After from httpx/openai response headers or message if available
    retry_after: float | None = None
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None)
    if headers is not None:
        raw_ra = headers.get("retry-after") or headers.get("Retry-After")
        if raw_ra is not None:
            try:
                retry_after = max(0.0, min(15.0, float(raw_ra)))
            except (TypeError, ValueError):
                retry_after = None
    if retry_after is None:
        m = _RETRY_AFTER_RE.search(str(exc))
        if m:
            try:
                retry_after = max(0.0, min(15.0, float(m.group(1))))
            except ValueError:
                retry_after = None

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
        self.base_url: str = str(getattr(primary, "base_url", "") or "")
        self.last_base_url: str = self.base_url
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
    ) -> LLMResponse:
        self.stats.total_calls += 1
        last_exc: Exception | None = None
        now = time.monotonic()

        # Skip providers whose circuit breaker is open unless ALL providers are open (emergency probe).
        all_open = all(self._is_circuit_open(i, now) for i in range(len(self.clients)))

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
            if not all_open and self._is_circuit_open(idx, now):
                self.stats.circuit_skipped += 1
                continue

            for attempt in range(self.max_retries_per_provider + 1):
                try:
                    sig = inspect.signature(client.complete)
                    if "on_reasoning_delta" in sig.parameters:
                        resp = await client.complete(
                            messages=messages,
                            tools=tools,
                            on_delta=track(on_delta),
                            on_reasoning_delta=track(on_reasoning_delta),
                        )
                    else:
                        resp = await client.complete(
                            messages=messages,
                            tools=tools,
                            on_delta=track(on_delta),
                        )
                    self._record_success(idx)
                    client_ep = str(getattr(client, "base_url", "") or "")
                    if not getattr(resp, "endpoint", "") and client_ep:
                        resp.endpoint = client_ep
                    self.last_base_url = getattr(resp, "endpoint", "") or client_ep
                    if idx > 0:
                        self.stats.failovers += 1
                    return resp
                except Exception as exc:
                    if streamed:
                        if on_stream_reset is None:
                            # A consumer without rollback cannot safely concatenate attempts.
                            raise
                        await on_stream_reset()
                        streamed = False
                    category, retry_after = classify_llm_error(exc)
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
                        self._record_failure(idx, time.monotonic(), force_open=True)
                        self.stats.fast_failovers += 1
                        break

                    self._record_failure(idx, time.monotonic())
                    if attempt < self.max_retries_per_provider and not self._is_circuit_open(
                        idx, time.monotonic()
                    ):
                        self.stats.retries += 1
                        delay = retry_after if retry_after is not None else self.base_backoff_sec * (2**attempt)
                        await asyncio.sleep(delay)

        assert last_exc is not None
        raise RuntimeError(
            f"All {len(self.clients)} LLM providers failed. Last error: {type(last_exc).__name__}: {last_exc}"
        ) from last_exc
