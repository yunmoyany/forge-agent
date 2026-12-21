"""Typed event stream emitted by the Agent Harness for CLI, Web SSE, and Observability."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EventType(str, Enum):
    RUN_STARTED = "run_started"
    STEP_STARTED = "step_started"
    LLM_REASONING_DELTA = "llm_reasoning_delta"
    LLM_DELTA = "llm_delta"
    LLM_STREAM_RESET = "llm_stream_reset"
    LLM_COMPLETED = "llm_completed"
    TOOL_CALL_REQUESTED = "tool_call_requested"
    TOOL_OUTPUT_DELTA = "tool_output_delta"
    HOOK_DECISION = "hook_decision"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_RESOLVED = "approval_resolved"
    TOOL_RESULT = "tool_result"
    SKILL_LOADED = "skill_loaded"
    SUBAGENT_STARTED = "subagent_started"
    SUBAGENT_COMPLETED = "subagent_completed"
    CONTEXT_COMPACTED = "context_compacted"
    DOOM_LOOP_WARNING = "doom_loop_warning"
    CHECKPOINT_CREATED = "checkpoint_created"
    POST_HOOK_RESULT = "post_hook_result"
    TODO_UPDATED = "todo_updated"
    RUN_CANCELLED = "run_cancelled"
    RUN_COMPLETED = "run_completed"
    RUN_FAILED = "run_failed"


class AgentEvent(BaseModel):
    type: EventType
    session_id: str
    run_id: str
    step: int = 0
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_sse(self, event_id: int | None = None) -> str:
        prefix = f"id: {event_id}\n" if event_id is not None else ""
        return f"{prefix}event: {self.type.value}\ndata: {self.model_dump_json()}\n\n"
