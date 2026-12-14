"""Transactional workspace file checkpointing and one-click rollback engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.storage.store import SessionStore


def capture_pre_edit_snapshot(workspace_root: Path, rel_path: str) -> tuple[bool, str | None] | None:
    """Safely capture a file's pre-edit content (or mark existed=False) before write_file / edit_file."""
    clean_path = (rel_path or "").strip()
    if not clean_path:
        return None
    try:
        target = resolve_safe_path(workspace_root, clean_path)
    except PermissionError:
        return None
    if not target.exists():
        return (False, None)
    if target.is_dir():
        return None
    try:
        # Guard against binary / huge snapshots (>1 MB)
        if target.stat().st_size > 1_000_000:
            return None
        with target.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            return (True, fh.read())
    except OSError:
        return None


def rollback_checkpoint(
    store: SessionStore,
    workspace_root: Path,
    checkpoint_id: str,
) -> dict[str, Any]:
    """Restore a single workspace file to its exact pre-edit state (or delete newly created file)."""
    cp = store.get_checkpoint(checkpoint_id)
    if cp is None:
        raise KeyError(f"Checkpoint '{checkpoint_id}' not found.")
    if cp["rolled_back"]:
        raise ValueError(f"Checkpoint '{checkpoint_id}' has already been rolled back.")

    rel_path = str(cp["rel_path"])
    target = resolve_safe_path(workspace_root, rel_path)
    if cp["existed"]:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="") as fh:
            fh.write(cp.get("before_content") or "")
        action = "restored"
    else:
        if target.exists() and target.is_file() and not target.is_symlink():
            target.unlink()
            action = "deleted_created_file"
        else:
            action = "already_absent"

    updated = store.mark_checkpoint_rolled_back(checkpoint_id)
    store.add_trace(
        session_id=cp["session_id"],
        run_id=cp["run_id"],
        step=int(cp["step"]),
        kind="rollback",
        name=f"rollback:{rel_path}",
        status="ok",
        metadata={"checkpoint_id": checkpoint_id, "rel_path": rel_path, "action": action},
    )
    return {
        "checkpoint_id": checkpoint_id,
        "rel_path": rel_path,
        "action": action,
        "checkpoint": {k: v for k, v in (updated or cp).items() if k != "before_content"},
    }


def rollback_run_checkpoints(
    store: SessionStore,
    workspace_root: Path,
    session_id: str,
    run_id: str,
) -> list[dict[str, Any]]:
    """Atomically roll back all active checkpoints for a run in reverse chronological (LIFO) order."""
    # list_checkpoints already returns newest first (ORDER BY rowid DESC) -> exact LIFO order!
    cps = store.list_checkpoints(session_id=session_id, run_id=run_id, include_content=False)
    results: list[dict[str, Any]] = []
    for cp in cps:
        if cp["rolled_back"]:
            continue
        results.append(rollback_checkpoint(store, workspace_root, cp["id"]))
    return results
