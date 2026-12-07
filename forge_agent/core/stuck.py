"""OpenHands-inspired multi-pattern Stuck / Doom-Loop Detector with two-stage recovery.

Monitors the real-time tool action/observation stream and catches:
1. `repeat_action`  : identical (tool_name, args) repeated >= threshold times.
2. `repeat_error`   : consecutive tool errors >= threshold (even with varying args).
3. `ping_pong`      : alternating A -> B -> A -> B cycle (>= 4 steps).

Two-stage recovery:
- Stage 1 ("nudge") : emits DOOM_LOOP_WARNING and injects targeted self-correction guidance.
- Stage 2 ("halt")  : if the agent stays stuck across `max_nudges`, cleanly halts the run.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class StuckSignal:
    pattern: str  # repeat_action | repeat_error | ping_pong
    recovery_stage: str  # nudge | halt
    tool_name: str
    message: str
    nudge_count: int


@dataclass(slots=True)
class _ToolRecord:
    tool_name: str
    action_sig: str
    is_error: bool
    obs_hash: str


class StuckDetector:
    """Real-time loop guard tracking pre-call signatures and post-call observation outcomes."""

    def __init__(self, threshold: int = 3, max_nudges: int = 2) -> None:
        self.threshold = max(2, int(threshold))
        self.max_nudges = max(1, int(max_nudges))
        self._pre_signatures: list[str] = []
        self._history: list[_ToolRecord] = []
        self._nudge_count: int = 0
        self._last_error_nudge_at: int = 0

    @staticmethod
    def _signature(tool_name: str, arguments: dict[str, Any]) -> str:
        return f"{tool_name}:{json.dumps(arguments, sort_keys=True, ensure_ascii=False)}"

    @staticmethod
    def _hash_output(output: str) -> str:
        normalized = " ".join(output.strip().split())[:400]
        return hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()[:12]

    def check_pre_call(self, tool_name: str, arguments: dict[str, Any]) -> StuckSignal | None:
        """Inspect upcoming tool call BEFORE execution for exact repeats or A-B-A-B ping-pong."""
        sig = self._signature(tool_name, arguments)
        self._pre_signatures.append(sig)

        # 1. Exact consecutive/window duplicate tool calls
        window = self._pre_signatures[-self.threshold :]
        if len(window) >= self.threshold and window.count(sig) >= self.threshold:
            self._nudge_count += 1
            stage = "halt" if self._nudge_count > self.max_nudges else "nudge"
            msg = (
                f"Doom-loop detected (repeat_action): tool '{tool_name}' called {self.threshold} times "
                "with identical arguments. Try a fundamentally different approach or summarize what is blocking you."
            )
            return StuckSignal(
                pattern="repeat_action",
                recovery_stage=stage,
                tool_name=tool_name,
                message=msg,
                nudge_count=self._nudge_count,
            )

        # 2. Alternating A -> B -> A -> B ping-pong cycle
        if len(self._pre_signatures) >= 4:
            a1, b1, a2, b2 = self._pre_signatures[-4:]
            if a1 == a2 and b1 == b2 and a1 != b1:
                self._nudge_count += 1
                stage = "halt" if self._nudge_count > self.max_nudges else "nudge"
                msg = (
                    f"Stuck ping-pong loop detected between '{a1.split(':', 1)[0]}' and '{b1.split(':', 1)[0]}'. "
                    "Stop alternating between the same two actions—step back, inspect the root cause, or ask the user."
                )
                return StuckSignal(
                    pattern="ping_pong",
                    recovery_stage=stage,
                    tool_name=tool_name,
                    message=msg,
                    nudge_count=self._nudge_count,
                )

        return None

    def record_observation(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        is_error: bool,
        output: str,
    ) -> StuckSignal | None:
        """Inspect completed tool result for consecutive error spirals (even with tweaked args)."""
        rec = _ToolRecord(
            tool_name=tool_name,
            action_sig=self._signature(tool_name, arguments),
            is_error=is_error,
            obs_hash=self._hash_output(output),
        )
        self._history.append(rec)

        if not is_error:
            return None

        # Count trailing consecutive errors
        consec_errors = 0
        for item in reversed(self._history):
            if item.is_error:
                consec_errors += 1
            else:
                break

        # Trigger when consecutive error streak crosses threshold (and avoid firing on every single subsequent call)
        if consec_errors >= self.threshold and (len(self._history) - self._last_error_nudge_at) >= self.threshold:
            self._last_error_nudge_at = len(self._history)
            self._nudge_count += 1
            stage = "halt" if self._nudge_count > self.max_nudges else "nudge"
            msg = (
                f"Stuck error spiral detected (repeat_error): {consec_errors} consecutive tool failures "
                f"(latest: '{tool_name}'). Re-read the relevant file or error trace before trying another edit/command."
            )
            return StuckSignal(
                pattern="repeat_error",
                recovery_stage=stage,
                tool_name=tool_name,
                message=msg,
                nudge_count=self._nudge_count,
            )

        return None
