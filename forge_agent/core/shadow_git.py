"""Isolated Git snapshots with version-checked, path-scoped workspace recovery."""

from __future__ import annotations

import asyncio
import re
import shutil
from typing import Callable
from pathlib import Path

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_WORKSPACE_LOCKS: dict[str, asyncio.Lock] = {}


def _get_workspace_lock(workspace_root: Path) -> asyncio.Lock:
    key = str(workspace_root.resolve())
    lock = _WORKSPACE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _WORKSPACE_LOCKS[key] = lock
    return lock

_SHADOW_EXCLUDES = """.git/
.forge/
.venv/
venv/
node_modules/
__pycache__/
.pytest_cache/
.mypy_cache/
.ruff_cache/
dist/
build/
target/
.next/
*.pyc
*.db
*.db-wal
*.db-shm
*.sqlite
*.sqlite3
.env
.env.*
*.pem
*.key
id_rsa
id_rsa.*
id_ed25519
id_ed25519.*
id_ecdsa
id_ecdsa.*
id_dsa
id_dsa.*
.npmrc
.netrc
.pypirc
"""


def _close_proc_transport(proc: asyncio.subprocess.Process | None) -> None:
    if proc is None:
        return
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:
            pass


def _git_available() -> bool:
    return shutil.which("git") is not None


async def _run_shadow_git(
    shadow_dir: Path,
    workspace_root: Path,
    *args: str,
    timeout: float = 10.0,
) -> tuple[int, str, str]:
    cmd = [
        "git",
        f"--git-dir={shadow_dir}",
        f"--work-tree={workspace_root}",
        "-c",
        "core.bare=false",
        "-c",
        "user.name=ForgeAgent",
        "-c",
        "user.email=forge@local",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.safecrlf=false",
        "-c",
        "core.quotepath=false",
        "--literal-pathspecs",
        *args,
    ]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(workspace_root),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        try:
            proc.kill()
            await asyncio.wait_for(proc.communicate(), timeout=2.0)
        except Exception:
            pass
        # Clean stale index.lock left behind by a killed git add/read-tree
        idx_lock = shadow_dir / "index.lock"
        if idx_lock.exists():
            try:
                idx_lock.unlink()
            except OSError:
                pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        return -1, "", "shadow git command timed out"
    finally:
        _close_proc_transport(proc)
    return (
        proc.returncode if proc.returncode is not None else -1,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
    )


async def _ensure_shadow_repo(workspace_root: Path) -> Path | None:
    if not _git_available():
        return None
    ws = workspace_root.resolve()
    if not ws.exists() or not ws.is_dir():
        return None
    shadow_dir = ws / ".forge" / "shadow_git"
    if not (shadow_dir / "HEAD").exists():
        shadow_dir.mkdir(parents=True, exist_ok=True)
        proc = await asyncio.create_subprocess_exec(
            "git",
            "init",
            "--bare",
            str(shadow_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=8.0)
        finally:
            _close_proc_transport(proc)
        if proc.returncode != 0:
            return None
    exclude_file = shadow_dir / "info" / "exclude"
    exclude_file.parent.mkdir(parents=True, exist_ok=True)
    existing_excl = exclude_file.read_text(encoding="utf-8", errors="ignore") if exclude_file.exists() else ""
    existing_lines = {ln.strip() for ln in existing_excl.splitlines() if ln.strip()}
    required_lines = [ln.strip() for ln in _SHADOW_EXCLUDES.splitlines() if ln.strip()]
    if any(req not in existing_lines for req in required_lines):
        extra_custom = [
            ln for ln in existing_excl.splitlines()
            if ln.strip() and ln.strip() not in set(required_lines)
        ]
        merged = _SHADOW_EXCLUDES
        if extra_custom:
            merged += "\n".join(extra_custom) + "\n"
        exclude_file.write_text(merged, encoding="utf-8")
    return shadow_dir


async def _git(ws: Path, *args: str) -> str:
    rc, out, err = await _run_shadow_git(ws / ".forge" / "shadow_git", ws, *args)
    if rc:
        raise ValueError(err.strip() or "无法核对快照，已停止恢复")
    return out


async def _capture(ws: Path) -> str:
    if await _ensure_shadow_repo(ws) is None:
        raise ValueError("Shadow Git 不可用")
    await _git(ws, "add", "-A")
    return (await _git(ws, "write-tree")).strip()


async def capture_workspace_snapshot(workspace_root: Path) -> str | None:
    ws = workspace_root.resolve()
    async with _get_workspace_lock(ws):
        try:
            return await _capture(ws)
        except ValueError:
            return None


async def capture_workspace_change(root: Path, before: str) -> tuple[str | None, str]:
    """Record the same immutable post-command tree that produced the displayed diff."""
    ws = root.resolve()
    if not _HEX_SHA_RE.fullmatch(before):
        return None, ""
    async with _get_workspace_lock(ws):
        try:
            after = await _capture(ws)
            return after, await _git(ws, "diff", "--no-ext-diff", "--no-textconv", before, after)
        except ValueError:
            return None, ""


async def diff_workspace_snapshot(workspace_root: Path, before_tree_sha: str) -> str:
    return (await capture_workspace_change(workspace_root, before_tree_sha))[1]


async def _entries(ws: Path, sha: str) -> dict[str, str]:
    if not _HEX_SHA_RE.fullmatch(sha):
        raise ValueError("Invalid snapshot SHA.")
    data = await _git(ws, "ls-tree", "-rz", sha)
    entries = {}
    for row in data.split("\0"):
        if row:
            info, name = row.split("\t", 1)
            if "\ufffd" in name:
                raise ValueError("无法可靠识别快照中的文件名")
            entries[name] = info
    return entries


async def _plan(ws: Path, before: str, after: str | None) -> dict:
    from forge_agent.core.hooks import matches_denied_secret_path

    current = await _capture(ws)
    target = await _entries(ws, before)
    existing = await _entries(ws, current)
    expected = await _entries(ws, after) if after else {}
    files = []
    for name in sorted(target.keys() | existing.keys()):
        old, now = target.get(name), existing.get(name)
        if old == now:
            continue
        path = ws / name
        reason = ""
        if matches_denied_secret_path(name, resolved_path=path):
            reason = "敏感凭据文件禁止通过快照恢复"
        elif not after:
            reason = "旧快照缺少执行后版本"
        elif expected.get(name) != now:
            reason = "后续改动或新增文件"
        elif (path.resolve() != path or not path.resolve().is_relative_to(ws)
              or (path.exists() and (not now or not path.is_file() or path.stat().st_nlink > 1))
              or any(item and not item.startswith("100") for item in (old, now))):
            reason = "链接、目录或未纳入快照的文件"
        action = "删除" if not old else ("重建" if not now else "还原")
        files.append({"path": name, "action": action, "protected": reason})
    return {"preview_id": current, "files": files}


async def preview_restore(workspace_root: Path, before: str, after: str | None) -> dict:
    ws = workspace_root.resolve()
    async with _get_workspace_lock(ws):
        return await _plan(ws, before, after)


async def apply_restore(root: Path, before: str, after: str | None, preview_id: str,
                        paths: list[str], save_undo: Callable[[str, str], dict]) -> dict:
    """Save the exact inverse before touching files. Leave unrelated files and Git indexes alone."""
    ws = root.resolve()
    async with _get_workspace_lock(ws):
        plan = await _plan(ws, before, after)
        if preview_id != plan["preview_id"]:
            raise ValueError("工作区已变化，请重新预览")
        allowed = {f["path"] for f in plan["files"] if not f["protected"]}
        selected = sorted(set(paths))
        if not selected or not set(selected) <= allowed:
            raise ValueError("所选文件有后续改动或缺少版本依据，已保留当前内容")
        # Construct the expected result in the shadow index, then restore its
        # original state before the final comparison and working-tree update.
        target_entries = await _entries(ws, before)
        to_restore = [p for p in selected if p in target_entries]
        to_delete = [p for p in selected if p not in target_entries]
        try:
            if to_restore:
                await _git(ws, "restore", "--staged", f"--source={before}", "--", *to_restore)
            if to_delete:
                await _git(ws, "rm", "--cached", "--ignore-unmatch", "--", *to_delete)
            projected = (await _git(ws, "write-tree")).strip()
        finally:
            await _git(ws, "read-tree", preview_id)
        if await _capture(ws) != preview_id:
            raise ValueError("工作区已变化，请重新预览")
        undo = save_undo(preview_id, projected)
        from forge_agent.sandbox.base import resolve_safe_path

        try:
            if to_restore:
                await _git(ws, "restore", "--worktree", f"--source={before}", "--", *to_restore)
            for rel in to_delete:
                fp = resolve_safe_path(ws, rel)
                if fp.exists() and not fp.is_dir():
                    fp.unlink()
        except Exception as exc:
            raise ValueError(f"工作区回滚未完成，已生成撤销快照 {undo['id']} 可恢复: {exc}") from exc
        if await _capture(ws) != projected:
            raise ValueError("恢复期间文件发生变化，请检查差异和撤销快照")
        return {"paths": selected, "undo_id": undo["id"], "remaining": len(allowed - set(selected))}


async def restore_workspace_snapshot(workspace_root: Path, target_tree_sha: str, *,
                                     expected_tree: str | None = None) -> tuple[bool, str]:
    """Low-level restore for callers explicitly supplying the complete expected current tree."""
    if not _HEX_SHA_RE.fullmatch(target_tree_sha):
        return False, "Invalid snapshot SHA."
    if not expected_tree:
        return False, "Expected an explicit post-edit snapshot."
    try:
        plan = await preview_restore(workspace_root, target_tree_sha, expected_tree)
        if any(f["protected"] for f in plan["files"]):
            raise ValueError("工作区包含后续改动")
        if not plan["files"]:
            return True, f"Workspace already matches shadow snapshot {target_tree_sha[:10]}."
        await apply_restore(workspace_root, target_tree_sha, expected_tree, expected_tree,
                            [f["path"] for f in plan["files"]], lambda old, _: {"id": old})
        return True, f"Workspace restored to shadow snapshot {target_tree_sha[:10]}."
    except ValueError as exc:
        return False, str(exc)
