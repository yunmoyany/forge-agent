"""Phase 4: Tenant-level Token Bucket rate limiter enforcing RPM and TPM governance quotas."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any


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
        self.refill(now)
        self.tokens = max(0.0, self.tokens - max(0.0, cost))


class TenantRateLimiter:
    """Per-tenant RPM (runs/min) and TPM (tokens/min) Token Bucket governance limiter."""

    def __init__(self, rpm_limit: int = 30, tpm_limit: int = 200_000) -> None:
        self.rpm_limit = max(1, rpm_limit)
        self.tpm_limit = max(1000, tpm_limit)
        self._rpm_buckets: dict[str, _Bucket] = {}
        self._tpm_buckets: dict[str, _Bucket] = {}

    def _get_buckets(self, tenant_id: str, now: float) -> tuple[_Bucket, _Bucket]:
        if tenant_id not in self._rpm_buckets:
            self._rpm_buckets[tenant_id] = _Bucket(
                capacity=float(self.rpm_limit),
                refill_per_sec=self.rpm_limit / 60.0,
                tokens=float(self.rpm_limit),
                last_ts=now,
            )
            self._tpm_buckets[tenant_id] = _Bucket(
                capacity=float(self.tpm_limit),
                refill_per_sec=self.tpm_limit / 60.0,
                tokens=float(self.tpm_limit),
                last_ts=now,
            )
        return self._rpm_buckets[tenant_id], self._tpm_buckets[tenant_id]

    def check_and_consume_request(
        self, tenant_id: str = "default", estimated_tokens: int = 1000
    ) -> tuple[bool, float, str]:
        now = time.monotonic()
        rpm, tpm = self._get_buckets(tenant_id, now)

        ok_rpm, retry_rpm = rpm.try_consume(1.0, now)
        if not ok_rpm:
            return False, retry_rpm, f"RPM quota exceeded ({self.rpm_limit}/min) for tenant '{tenant_id}'."

        tpm.refill(now)
        if tpm.tokens < min(estimated_tokens, self.tpm_limit):
            retry_tpm = round(
                (min(estimated_tokens, self.tpm_limit) - tpm.tokens) / tpm.refill_per_sec, 2
            )
            return False, retry_tpm, f"TPM quota exceeded ({self.tpm_limit}/min) for tenant '{tenant_id}'."

        return True, 0.0, "ok"

    def record_token_usage(self, tenant_id: str, tokens: int) -> None:
        now = time.monotonic()
        _, tpm = self._get_buckets(tenant_id, now)
        tpm.deduct_post_usage(float(tokens), now)

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        tenants: dict[str, Any] = {}
        for tid in sorted(self._rpm_buckets.keys()):
            rpm, tpm = self._rpm_buckets[tid], self._tpm_buckets[tid]
            rpm.refill(now)
            tpm.refill(now)
            tenants[tid] = {
                "rpm_remaining": round(rpm.tokens, 2),
                "rpm_limit": self.rpm_limit,
                "tpm_remaining": int(tpm.tokens),
                "tpm_limit": self.tpm_limit,
            }
        return {
            "defaults": {"rpm_limit": self.rpm_limit, "tpm_limit": self.tpm_limit},
            "tenants": tenants,
        }
