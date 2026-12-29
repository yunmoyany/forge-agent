"""Transactional workspace file checkpointing and one-click rollback engine."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import uuid
from pathlib import Path
from typing import Any

from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.storage.store import SessionStore, _utc_now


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
        with target.open("r", encoding="utf-8", newline="") as fh:
            return (True, fh.read())
    except (OSError, UnicodeError):
        return None


def version(content: str | None) -> str:
    return "absent" if content is None else hashlib.sha256(content.encode()).hexdigest()


def file_version(root: Path, rel: str) -> str | None:
    snap = capture_pre_edit_snapshot(root, rel)
    return version(snap[1]) if snap else None


_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _is_reparse_or_symlink(p: Path) -> bool:
    try:
        if p.is_symlink() or os.path.islink(str(p)):
            return True
        is_junc = getattr(p, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        st = os.lstat(p)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
            return True
    except OSError:
        return False
    return False


def _has_link_component(root: Path, rel: str) -> bool:
    """Check every intermediate parent component and leaf under `root` for symlinks or Windows junctions."""
    resolved_root = root.resolve()
    rel_path = Path(rel)
    if rel_path.is_absolute():
        try:
            rel_path = rel_path.relative_to(resolved_root)
        except ValueError:
            return True
    cur = resolved_root
    for part in rel_path.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if _is_reparse_or_symlink(cur):
            return True
    return False


def _clear_readonly(path: Path) -> None:
    try:
        if path.exists():
            st = path.stat()
            if not (st.st_mode & stat.S_IWUSR):
                path.chmod(st.st_mode | stat.S_IWUSR)
    except OSError:
        pass


def _replace(path: Path, text: str | None) -> None:
    if text is None:
        _clear_readonly(path)
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    orig_mode: int | None = None
    if path.exists():
        try:
            orig_mode = stat.S_IMODE(path.stat().st_mode)
        except OSError:
            orig_mode = None
        _clear_readonly(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_bytes(text.encode())
        os.replace(tmp, path)
        if orig_mode is not None:
            try:
                path.chmod(orig_mode)
            except OSError:
                pass
    finally:
        _clear_readonly(tmp)
        tmp.unlink(missing_ok=True)


def rollback_batch(store: SessionStore, root: Path, checkpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Plan every reverse edit before touching disk. Compensate write or DB failures."""
    original: dict[Path, str | None] = {}
    planned: dict[Path, str | None] = {}
    written: list[Path] = []
    results = []
    undo_run = f"undo_{uuid.uuid4().hex}"
    try:
        with store._connect(immediate=True) as conn:
            for cp in checkpoints:
                rel = cp["rel_path"]
                if _has_link_component(root, rel):
                    raise ValueError(f"{rel} 包含软链接或挂载点，请手动检查后恢复")
                path = resolve_safe_path(root, rel)
                if path.exists() and path.stat().st_nlink > 1:
                    raise ValueError(f"{rel} 是硬链接，请手动检查后恢复")
                if path not in original:
                    snap = capture_pre_edit_snapshot(root, rel)
                    if not snap:
                        raise ValueError(f"无法核对文件 {rel}，已停止恢复")
                    original[path] = snap[1]
                    planned[path] = snap[1]
                if cp["existed"] and cp.get("before_content") is None:
                    raise ValueError(f"{rel} 缺少备份内容，已停止恢复")
                if cp.get("after_version") != version(planned[path]):
                    raise ValueError(f"{rel} 已被修改或缺少写入后记录，已保留当前文件。请先检查差异")
                planned[path] = cp["before_content"] if cp["existed"] else None
                now = _utc_now()
                if not conn.execute(
                    "UPDATE file_checkpoints SET rolled_back=1, rolled_back_at=? WHERE id=? AND rolled_back=0",
                    (now, cp["id"]),
                ).rowcount:
                    raise ValueError(f"Checkpoint '{cp['id']}' has already been rolled back.")
                action = "restored" if cp["existed"] else "deleted_created_file"
                conn.execute(
                    """INSERT INTO traces(session_id,run_id,step,kind,name,status,metadata_json,created_at)
                       VALUES (?,?,?,'rollback',?,'ok',?,?)""",
                    (cp["session_id"], cp["run_id"], cp["step"], f"rollback:{rel}",
                     json.dumps({"checkpoint_id": cp["id"], "rel_path": rel, "action": action}), now),
                )
                info = {k: v for k, v in cp.items() if k != "before_content"}
                info.update(rolled_back=True, rolled_back_at=now)
                results.append(dict(checkpoint_id=cp["id"], rel_path=rel, action=action,
                                    checkpoint=info, undo_run_id=undo_run))
            for path, text in planned.items():
                rel = path.relative_to(root.resolve()).as_posix()
                if file_version(root, rel) != version(original[path]):
                    raise ValueError(f"{rel} 在恢复过程中发生变化")
                conn.execute(
                    """INSERT INTO file_checkpoints
                       (id,session_id,run_id,step,tool_name,rel_path,existed,before_content,after_version,created_at)
                       VALUES (?,?,?,0,'undo_rollback',?,?,?,?,?)""",
                    ("cp_" + uuid.uuid4().hex, checkpoints[0]["session_id"], undo_run, rel,
                     original[path] is not None, original[path], version(text), _utc_now()),
                )
                _replace(path, text)
                written.append(path)
    except Exception:
        resolved_root = root.resolve()
        for path in reversed(written):
            try:
                try:
                    rel = path.relative_to(resolved_root).as_posix()
                except ValueError:
                    rel = str(path)
                if file_version(root, rel) == version(planned[path]):
                    _replace(path, original[path])
            except Exception:
                # Continue compensating remaining written files even if one compensation fails.
                pass
        raise
    return results


def rollback_checkpoint(store: SessionStore, workspace_root: Path, checkpoint_id: str) -> dict[str, Any]:
    cp = store.get_checkpoint(checkpoint_id)
    if cp is None:
        raise KeyError(f"Checkpoint '{checkpoint_id}' not found.")
    if cp["rolled_back"]:
        raise ValueError(f"Checkpoint '{checkpoint_id}' has already been rolled back.")
    return rollback_batch(store, workspace_root, [cp])[0]


def rollback_run_checkpoints(
    store: SessionStore, workspace_root: Path, session_id: str, run_id: str,
) -> list[dict[str, Any]]:
    cps = store.list_checkpoints(session_id=session_id, run_id=run_id, include_content=True)
    return rollback_batch(store, workspace_root, [cp for cp in cps if not cp["rolled_back"]])
