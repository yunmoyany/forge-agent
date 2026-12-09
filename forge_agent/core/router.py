"""Phase 4 + v0.7: Multi-model intelligent router with exponential backoff, automatic failover, and circuit breaker."""

from __future__ import annotations

import asyncio
import inspect
import time
from dataclasses import dataclass, field
from typing import Any

from forge_agent.core.llm import DeltaCallback, LLMClient, LLMResponse


@dataclass(slots=True)
class RoutingStats:
    total_calls: int = 0
    retries: int = 0
    failovers: int = 0
    circuit_trips: int = 0
    circuit_skipped: int = 0
    errors_by_model: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_calls": self.total_calls,
            "retries": self.retries,
            "failovers": self.failovers,
            "circuit_trips": self.circuit_trips,
            "circuit_skipped": self.circuit_skipped,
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
        self.max_retries_per_provider = max(0, max_retries_per_provider)
        self.base_backoff_sec = base_backoff_sec
        self.circuit_failure_threshold = max(1, circuit_failure_threshold)
        self.circuit_cooldown_sec = max(0.0, circuit_cooldown_sec)
        self.stats = RoutingStats()
        # Track consecutive failures & open-until timestamp per client index
        self._consecutive_failures: dict[int, int] = {}
        self._open_until: dict[int, float] = {}

    def _is_circuit_open(self, idx: int, now: float) -> bool:
        open_until = self._open_until.get(idx, 0.0)
        return open_until > now

    def _record_success(self, idx: int) -> None:
        self._consecutive_failures[idx] = 0
        self._open_until.pop(idx, None)

    def _record_failure(self, idx: int, now: float) -> None:
        fails = self._consecutive_failures.get(idx, 0) + 1
        self._consecutive_failures[idx] = fails
        if fails >= self.circuit_failure_threshold:
            if not self._is_circuit_open(idx, now):
                self.stats.circuit_trips += 1
            self._open_until[idx] = now + self.circuit_cooldown_sec

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
        on_reasoning_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        self.stats.total_calls += 1
        last_exc: Exception | None = None
        now = time.monotonic()

        # Skip providers whose circuit breaker is open unless ALL providers are open (emergency probe).
        all_open = all(self._is_circuit_open(i, now) for i in range(len(self.clients)))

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
                            on_delta=on_delta,
                            on_reasoning_delta=on_reasoning_delta,
                        )
                    else:
                        resp = await client.complete(
                            messages=messages,
                            tools=tools,
                            on_delta=on_delta,
                        )
                    self._record_success(idx)
                    if idx > 0:
                        self.stats.failovers += 1
                    return resp
                except Exception as exc:
                    last_exc = exc
                    self.stats.errors_by_model[client.model] = (
                        self.stats.errors_by_model.get(client.model, 0) + 1
                    )
                    self._record_failure(idx, time.monotonic())
                    if attempt < self.max_retries_per_provider and not self._is_circuit_open(
                        idx, time.monotonic()
                    ):
                        self.stats.retries += 1
                        await asyncio.sleep(self.base_backoff_sec * (2**attempt))

        assert last_exc is not None
        raise RuntimeError(
            f"All {len(self.clients)} LLM providers failed. Last error: {type(last_exc).__name__}: {last_exc}"
        ) from last_exc
