"""Async Human-in-the-Loop (HITL) approval pause/resume manager."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from forge_agent.storage.store import SessionStore


@dataclass(slots=True)
class ApprovalResult:
    approved: bool
    comment: str = ""


@dataclass(slots=True)
class ApprovalRequest:
    id: str
    session_id: str
    run_id: str
    step: int
    tool_name: str
    arguments: dict[str, Any]
    reason: str
    risk_level: str
    tool_call_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "run_id": self.run_id,
            "step": self.step,
            "tool_call_id": self.tool_call_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "reason": self.reason,
            "risk_level": self.risk_level,
            "created_at": self.created_at,
        }


class ApprovalManager:
    """Coordinates pausing an async Agent run until a human approves or rejects a tool call."""

    def __init__(self, store: SessionStore | None = None) -> None:
        self._pending: dict[str, tuple[ApprovalRequest, asyncio.Future[ApprovalResult]]] = {}
        self._store = store

    def create_request(
        self,
        session_id: str,
        run_id: str,
        step: int,
        tool_name: str,
        arguments: dict[str, Any],
        reason: str,
        risk_level: str = "medium",
        tool_call_id: str = "",
    ) -> tuple[ApprovalRequest, asyncio.Future[ApprovalResult]]:
        loop = asyncio.get_running_loop()
        req = ApprovalRequest(
            id=f"apr_{uuid.uuid4().hex[:10]}",
            session_id=session_id,
            run_id=run_id,
            step=step,
            tool_name=tool_name,
            arguments=arguments,
            reason=reason,
            risk_level=risk_level,
            tool_call_id=tool_call_id,
        )
        fut: asyncio.Future[ApprovalResult] = loop.create_future()
        self._pending[req.id] = (req, fut)
        if self._store is not None:
            try:
                self._store.record_approval_request(
                    approval_id=req.id,
                    session_id=session_id,
                    run_id=run_id,
                    step=step,
                    tool_name=tool_name,
                    arguments=arguments,
                    reason=reason,
                    risk_level=risk_level,
                    tool_call_id=tool_call_id,
                )
            except Exception:
                pass
        return req, fut

    def get_request(self, approval_id: str) -> ApprovalRequest | None:
        entry = self._pending.get(approval_id)
        return entry[0] if entry is not None else None

    def resolve(self, approval_id: str, approved: bool, comment: str = "") -> bool:
        """Atomically resolve a PENDING approval only (compare-and-swap).

        Once an approval is already approved/rejected/cancelled/expired in storage (or its future is
        already done/cancelled), late clicks never overwrite terminal state or re-enable the tool call.
        """
        entry = self._pending.get(approval_id)
        if entry is None:
            return False
        req, fut = entry
        if fut.done():
            # Awaiter already gone (e.g. task cancelled): never record an executable approval for it.
            self._pending.pop(approval_id, None)
            if fut.cancelled() and self._store is not None:
                try:
                    self._store.update_approval_status(approval_id, "cancelled", comment="Awaiter cancelled.")
                except Exception:
                    pass
            return False
        new_status = "approved" if approved else "rejected"

        # Persist terminal transition FIRST (atomic `WHERE status = 'pending'`) before waking the run.
        if self._store is not None:
            stored = None
            try:
                stored = self._store.get_approval_request(approval_id)
            except Exception:
                stored = None
            if stored is not None and str(stored.get("status") or "") != "pending":
                # DB already reached a terminal/expired state — drop stale in-memory entry, never execute.
                self._pending.pop(approval_id, None)
                if not fut.done():
                    fut.set_result(ApprovalResult(approved=False, comment=f"Approval already {stored.get('status')}"))
                return False
            try:
                if not self._store.update_approval_status(approval_id, new_status, comment=comment):
                    self._pending.pop(approval_id, None)
                    if not fut.done():
                        fut.set_result(ApprovalResult(approved=False, comment="Approval no longer pending."))
                    return False
            except Exception as exc:
                # Fail-closed: if terminal status could not be persisted (e.g. SQLite locked), never
                # wake the run with an executable approval that storage still records as pending.
                self._pending.pop(approval_id, None)
                if not fut.done():
                    fut.set_result(
                        ApprovalResult(
                            approved=False,
                            comment=f"Approval persistence failed (fail-closed): {type(exc).__name__}",
                        )
                    )
                return False

        self._pending.pop(approval_id, None)
        if fut.done():
            return False
        fut.set_result(ApprovalResult(approved=approved, comment=comment))
        if self._store is not None:
            try:
                from forge_agent.core.audit import record_audit_event

                record_audit_event(
                    self._store,
                    event_type="approval_decided",
                    actor="local",
                    session_id=req.session_id,
                    resource=req.tool_name,
                    outcome="ok" if approved else "denied",
                    detail={
                        "approval_id": req.id,
                        "run_id": req.run_id,
                        "step": req.step,
                        "tool_name": req.tool_name,
                        "approved": bool(approved),
                        "risk_level": req.risk_level,
                        "reason": req.reason,
                        "comment": comment,
                        "arguments": req.arguments,
                    },
                )
            except Exception:
                pass
        return True

    def list_pending(self, session_id: str | None = None) -> list[dict[str, Any]]:
        items = []
        for req, fut in self._pending.values():
            if fut.done():
                continue
            if session_id and req.session_id != session_id:
                continue
            items.append(req.to_dict())
        return items

    def cancel_for_run(self, run_id: str) -> None:
        to_remove = [aid for aid, (req, _) in self._pending.items() if req.run_id == run_id]
        for aid in to_remove:
            _, fut = self._pending.pop(aid)
            if not fut.done():
                fut.set_result(ApprovalResult(approved=False, comment="Run cancelled."))
            if self._store is not None:
                try:
                    self._store.update_approval_status(aid, "cancelled", comment="Run cancelled.")
                except Exception:
                    pass
