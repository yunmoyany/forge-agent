"""Shadow Git Workspace Snapshots (Cline / OpenCode pattern).

Maintains an isolated bare Git repository under `<workspace>/.forge/shadow_git`
(`--git-dir=<shadow> --work-tree=<workspace>`) so ForgeAgent can snapshot and atomically
roll back ALL workspace file modifications—including side effects created by `run_bash`
scripts—without ever touching or polluting the project's real `.git/` history.
"""

from __future__ import annotations

import asyncio
import re
import shutil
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
    if ".forge/" not in existing_excl:
        exclude_file.write_text(_SHADOW_EXCLUDES, encoding="utf-8")
    return shadow_dir


async def capture_workspace_snapshot(workspace_root: Path) -> str | None:
    """Capture an immutable Git tree SHA of the entire non-ignored workspace state."""
    ws = workspace_root.resolve()
    async with _get_workspace_lock(ws):
        shadow_dir = await _ensure_shadow_repo(ws)
        if shadow_dir is None:
            return None
        rc_add, _, _ = await _run_shadow_git(shadow_dir, ws, "add", "-A")
        if rc_add != 0:
            return None
        rc_tree, out_tree, _ = await _run_shadow_git(shadow_dir, ws, "write-tree")
        if rc_tree != 0:
            return None
        sha = out_tree.strip()
        return sha if len(sha) >= 7 else None


async def diff_workspace_snapshot(workspace_root: Path, before_tree_sha: str) -> str:
    """Return unified diff between a captured shadow tree SHA and current workspace state."""
    sha = (before_tree_sha or "").strip()
    if not sha or not _HEX_SHA_RE.match(sha):
        return ""
    ws = workspace_root.resolve()
    async with _get_workspace_lock(ws):
        shadow_dir = await _ensure_shadow_repo(ws)
        if shadow_dir is None:
            return ""
        await _run_shadow_git(shadow_dir, ws, "add", "-A")
        rc, out, _ = await _run_shadow_git(shadow_dir, ws, "diff", "--cached", sha)
        return out if rc == 0 else ""


async def restore_workspace_snapshot(workspace_root: Path, target_tree_sha: str) -> tuple[bool, str]:
    """Atomically restore the workspace to a captured shadow tree SHA (reverts modified, deleted, and newly created files)."""
    sha = target_tree_sha.strip()
    if not sha or not _HEX_SHA_RE.match(sha):
        return False, "Invalid snapshot SHA."
    ws = workspace_root.resolve()
    async with _get_workspace_lock(ws):
        shadow_dir = await _ensure_shadow_repo(ws)
        if shadow_dir is None:
            return False, "Git is not available for shadow snapshot restore."
        # Stage current files first so read-tree --reset -u cleanly detects & removes newly added files too
        await _run_shadow_git(shadow_dir, ws, "add", "-A")
        rc_reset, _, err_reset = await _run_shadow_git(shadow_dir, ws, "read-tree", "--reset", "-u", sha)
        if rc_reset != 0:
            return False, f"Shadow restore failed: {err_reset.strip()}"
        # Clean any remaining untracked files outside excluded directories (.git, .forge, .venv, *.db)
        await _run_shadow_git(shadow_dir, ws, "clean", "-fd")
        return True, f"Workspace restored to shadow snapshot {sha[:10]}."
