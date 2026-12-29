"""Phase 4: Tenant-level Token Bucket rate limiter enforcing RPM and TPM governance quotas."""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Any

_MAX_OVERDRAFT_MULTIPLIER = 2.0


def normalize_tenant_id(tenant_id: str | None) -> str:
    """Normalize caller-supplied tenant IDs so whitespace/case variations cannot bypass quotas."""
    cleaned = " ".join(str(tenant_id or "").strip().split()).lower()[:128]
    return cleaned or "default"


@dataclass(slots=True)
class _Bucket:
    capacity: float
    refill_per_sec: float
    tokens: float
    last_ts: float

    def refill(self, now: float) -> None:
        elapsed = max(0.0, now - self.last_ts)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)
        self.last_ts = max(self.last_ts, now)

    def try_consume(self, cost: float, now: float) -> tuple[bool, float]:
        self.refill(now)
        if self.tokens >= cost:
            self.tokens -= cost
            return True, 0.0
        deficit = cost - self.tokens
        retry_after = deficit / self.refill_per_sec if self.refill_per_sec > 0 else 60.0
        return False, round(retry_after, 2)

    def deduct_post_usage(self, cost: float, now: float) -> None:
        """Deduct actual post-run token consumption with bounded overdraft debt so big spikes enforce cooldown."""
        self.refill(now)
        floor = -self.capacity * _MAX_OVERDRAFT_MULTIPLIER
        self.tokens = max(floor, self.tokens - max(0.0, cost))

    def refund(self, amount: float, now: float) -> None:
        self.refill(now)
        self.tokens = min(self.capacity, self.tokens + max(0.0, amount))

    def is_full(self, now: float) -> bool:
        self.refill(now)
        return self.tokens >= self.capacity - 1e-6


class TenantRateLimiter:
    """Per-tenant RPM (runs/min) and TPM (tokens/min) Token Bucket governance limiter."""

    def __init__(self, rpm_limit: int = 30, tpm_limit: int = 2_000_000, max_tenants: int = 1000) -> None:
        self.rpm_limit = max(1, rpm_limit)
        self.tpm_limit = max(1000, tpm_limit)
        self.max_tenants = max(16, int(max_tenants))
        self._rpm_buckets: dict[str, _Bucket] = {}
        self._tpm_buckets: dict[str, _Bucket] = {}
        self._reserved_tpm: dict[str, deque[float]] = {}
        # Overflow tenants settle TPM against overflow bucket via their own per-tenant FIFO reservation queues.
        self._overflow_tenants: dict[str, None] = {}
        self._overflow_reserved_by_tenant: dict[str, deque[float]] = {}
        now = time.monotonic()
        # Shared overflow bucket prevents tenant-ID spray from evicting actively throttled tenants
        self._overflow_rpm = _Bucket(
            capacity=float(self.rpm_limit),
            refill_per_sec=self.rpm_limit / 60.0,
            tokens=float(self.rpm_limit),
            last_ts=now,
        )
        self._overflow_tpm = _Bucket(
            capacity=float(self.tpm_limit),
            refill_per_sec=self.tpm_limit / 60.0,
            tokens=float(self.tpm_limit),
            last_ts=now,
        )
        self._overflow_reserved: deque[float] = deque(maxlen=64)

    def update_limits(self, *, rpm_limit: int | None = None, tpm_limit: int | None = None) -> None:
        """Live-update RPM/TPM limits and immediately re-scale all active tenant buckets."""
        now = time.monotonic()
        if rpm_limit is not None:
            new_rpm = max(1, int(rpm_limit))
            self.rpm_limit = new_rpm
            for b in (*self._rpm_buckets.values(), self._overflow_rpm):
                b.refill(now)
                old_cap = b.capacity
                b.capacity = float(new_rpm)
                b.refill_per_sec = new_rpm / 60.0
                if b.capacity > old_cap:
                    b.tokens = min(b.capacity, b.tokens + (b.capacity - old_cap))
                else:
                    b.tokens = min(b.capacity, b.tokens)
        if tpm_limit is not None:
            new_tpm = max(1000, int(tpm_limit))
            self.tpm_limit = new_tpm
            for b in (*self._tpm_buckets.values(), self._overflow_tpm):
                b.refill(now)
                old_cap = b.capacity
                b.capacity = float(new_tpm)
                b.refill_per_sec = new_tpm / 60.0
                if b.capacity > old_cap:
                    b.tokens = min(b.capacity, b.tokens + (b.capacity - old_cap))
                else:
                    b.tokens = min(b.capacity, max(-b.capacity * _MAX_OVERDRAFT_MULTIPLIER, b.tokens))

    def _try_evict_unconstrained(self, now: float) -> bool:
        """Evict the oldest fully-refilled (unconstrained) bucket. Never evicts a throttled/indebted tenant."""
        if len(self._rpm_buckets) < self.max_tenants:
            return True
        candidates = [
            tid
            for tid in self._rpm_buckets
            if self._rpm_buckets[tid].is_full(now) and self._tpm_buckets[tid].is_full(now)
        ]
        if not candidates:
            return False
        oldest_tid = min(
            candidates,
            key=lambda tid: max(self._rpm_buckets[tid].last_ts, self._tpm_buckets[tid].last_ts),
        )
        self._rpm_buckets.pop(oldest_tid, None)
        self._tpm_buckets.pop(oldest_tid, None)
        self._reserved_tpm.pop(oldest_tid, None)
        return True

    def _get_buckets(self, tenant_id: str, now: float) -> tuple[_Bucket, _Bucket, deque[float], str]:
        tid = normalize_tenant_id(tenant_id)
        if tid in self._rpm_buckets:
            return self._rpm_buckets[tid], self._tpm_buckets[tid], self._reserved_tpm[tid], tid
        if not self._try_evict_unconstrained(now):
            # Track overflow tenant with its OWN reservation queue so post-run settlement never mixes FIFO.
            self._overflow_tenants.pop(tid, None)
            self._overflow_tenants[tid] = None
            max_tracked = max(64, self.max_tenants * 4)
            while len(self._overflow_tenants) > max_tracked:
                oldest_tid, _ = next(iter(self._overflow_tenants.items()))
                self._overflow_tenants.pop(oldest_tid, None)
                self._overflow_reserved_by_tenant.pop(oldest_tid, None)
            rq = self._overflow_reserved_by_tenant.get(tid)
            if rq is None:
                rq = deque(maxlen=64)
                self._overflow_reserved_by_tenant[tid] = rq
            return self._overflow_rpm, self._overflow_tpm, rq, tid
        self._rpm_buckets[tid] = _Bucket(
            capacity=float(self.rpm_limit),
            refill_per_sec=self.rpm_limit / 60.0,
            tokens=float(self.rpm_limit),
            last_ts=now,
        )
        self._tpm_buckets[tid] = _Bucket(
            capacity=float(self.tpm_limit),
            refill_per_sec=self.tpm_limit / 60.0,
            tokens=float(self.tpm_limit),
            last_ts=now,
        )
        self._reserved_tpm[tid] = deque(maxlen=64)
        return self._rpm_buckets[tid], self._tpm_buckets[tid], self._reserved_tpm[tid], tid

    def check_and_consume_request(
        self, tenant_id: str = "default", estimated_tokens: int = 1000
    ) -> tuple[bool, float, str]:
        now = time.monotonic()
        rpm, tpm, reserved_q, tid = self._get_buckets(tenant_id, now)
        rpm.refill(now)
        tpm.refill(now)

        if rpm.tokens < 1.0:
            retry_rpm = round((1.0 - rpm.tokens) / rpm.refill_per_sec, 2) if rpm.refill_per_sec > 0 else 60.0
            return False, retry_rpm, f"RPM quota exceeded ({self.rpm_limit}/min) for tenant '{tid}'."

        needed_tokens = float(min(max(0, int(estimated_tokens)), self.tpm_limit))
        if tpm.tokens < needed_tokens:
            retry_tpm = (
                round((needed_tokens - tpm.tokens) / tpm.refill_per_sec, 2) if tpm.refill_per_sec > 0 else 60.0
            )
            return False, retry_tpm, f"TPM quota exceeded ({self.tpm_limit}/min) for tenant '{tid}'."

        # Atomically commit BOTH RPM and entry TPM reservation only after both checks succeed
        rpm.tokens -= 1.0
        if needed_tokens > 0:
            tpm.tokens -= needed_tokens
            reserved_q.append(needed_tokens)
        return True, 0.0, "ok"

    def record_token_usage(self, tenant_id: str, tokens: int) -> None:
        """Settle a prior TPM reservation WITHOUT creating new buckets or evicting active tenants."""
        now = time.monotonic()
        tid = normalize_tenant_id(tenant_id)
        if tid in self._rpm_buckets:
            tpm = self._tpm_buckets[tid]
            reserved_q = self._reserved_tpm[tid]
        elif tid in self._overflow_reserved_by_tenant:
            tpm = self._overflow_tpm
            reserved_q = self._overflow_reserved_by_tenant[tid]
        else:
            # No outstanding reservation (never created or already settled) — never fabricate a bucket.
            return
        reserved = reserved_q.popleft() if reserved_q else 0.0
        if tid in self._overflow_reserved_by_tenant and not reserved_q:
            self._overflow_reserved_by_tenant.pop(tid, None)
            self._overflow_tenants.pop(tid, None)
        actual = float(max(0, int(tokens)))
        delta = actual - reserved
        if delta > 0:
            tpm.deduct_post_usage(delta, now)
        elif delta < 0:
            tpm.refund(-delta, now)

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        tenants: dict[str, Any] = {}
        for tid in sorted(self._rpm_buckets.keys()):
            rpm, tpm = self._rpm_buckets[tid], self._tpm_buckets[tid]
            rpm.refill(now)
            tpm.refill(now)
            tenants[tid] = {
                "rpm_remaining": round(max(0.0, rpm.tokens), 2),
                "rpm_limit": self.rpm_limit,
                "tpm_remaining": max(0, int(tpm.tokens)),
                "tpm_debt": max(0, int(-tpm.tokens)),
                "tpm_limit": self.tpm_limit,
            }
        return {
            "defaults": {"rpm_limit": self.rpm_limit, "tpm_limit": self.tpm_limit},
            "tenants": tenants,
        }
