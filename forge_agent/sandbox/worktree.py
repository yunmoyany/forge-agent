"""Codex / Claude Code-inspired isolated Git Worktree manager.

Allows spinning up an isolated branch & workspace directory under `.forge/worktrees/<slug>`
so experimental edits or parallel tasks never pollute the developer's main working tree.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")


@dataclass(slots=True)
class WorktreeInfo:
    path: str
    branch: str
    head: str
    is_main: bool = False
    is_forge_managed: bool = False
    base_commit: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "branch": self.branch,
            "head": self.head,
            "is_main": self.is_main,
            "is_forge_managed": self.is_forge_managed,
            "base_commit": self.base_commit,
        }


async def _run_git(cwd: Path, *args: str, timeout: float = 12.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        "git",
        "--no-pager",
        "-c",
        "core.fsmonitor=false",
        *args,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.communicate()
        except ProcessLookupError:
            pass
        raise
    finally:
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
    return (
        proc.returncode if proc.returncode is not None else -1,
        out_b.decode("utf-8", errors="replace").strip(),
        err_b.decode("utf-8", errors="replace").strip(),
    )


async def resolve_worktree_root(workspace: Path) -> Path | None:
    """Return the current worktree's own toplevel directory."""
    if not workspace.exists():
        return None
    try:
        rc, out, _ = await _run_git(workspace, "rev-parse", "--show-toplevel")
    except (FileNotFoundError, asyncio.TimeoutError, OSError):
        return None
    if rc != 0 or not out:
        return None
    return Path(out).resolve()


async def resolve_git_root(workspace: Path) -> Path | None:
    """Return the main Git repository root even when `workspace` is inside a linked worktree."""
    if not workspace.exists():
        return None
    try:
        rc, out, _ = await _run_git(workspace, "rev-parse", "--git-common-dir")
    except (FileNotFoundError, asyncio.TimeoutError, OSError):
        return None
    if rc == 0 and out:
        common_path = Path(out)
        if not common_path.is_absolute():
            common_path = (workspace / common_path).resolve()
        else:
            common_path = common_path.resolve()
        if common_path.name == ".git":
            return common_path.parent.resolve()
    return await resolve_worktree_root(workspace)


async def list_worktrees(workspace: Path) -> tuple[Path | None, list[WorktreeInfo]]:
    repo_root = await resolve_git_root(workspace)
    if repo_root is None:
        return None, []

    rc, out, _ = await _run_git(repo_root, "worktree", "list", "--porcelain")
    if rc != 0 or not out:
        return repo_root, []

    managed_dir = (repo_root / ".forge" / "worktrees").resolve()
    items: list[WorktreeInfo] = []
    cur: dict[str, str] = {}

    def _flush() -> None:
        wt_path_str = cur.get("worktree", "")
        if not wt_path_str:
            return
        wt_path = Path(wt_path_str).resolve()
        branch = cur.get("branch", "").removeprefix("refs/heads/") or "(detached)"
        head = cur.get("HEAD", "")[:8]
        is_main = wt_path == repo_root
        try:
            wt_path.relative_to(managed_dir)
            is_managed = True
        except ValueError:
            is_managed = False
        items.append(
            WorktreeInfo(
                path=str(wt_path),
                branch=branch,
                head=head,
                is_main=is_main,
                is_forge_managed=is_managed,
            )
        )

    for line in out.splitlines():
        if not line.strip():
            _flush()
            cur = {}
            continue
        if " " in line:
            k, v = line.split(" ", 1)
            cur[k.strip()] = v.strip()
        else:
            cur[line.strip()] = "1"
    _flush()
    return repo_root, items


def _normalize_slug(name: str) -> str:
    raw = re.sub(r"[^a-zA-Z0-9_-]+", "-", name.strip().lower()).strip("-_")
    if not raw or not _SLUG_RE.match(raw):
        raise ValueError("Worktree name must contain letters/digits (e.g. 'fix-auth' or 'exp-1').")
    return raw


async def create_worktree(workspace: Path, name: str) -> WorktreeInfo:
    repo_root = await resolve_git_root(workspace)
    if repo_root is None:
        raise ValueError("Current workspace is not inside a Git repository.")

    slug = _normalize_slug(name)
    branch = f"forge/{slug}"
    managed_root = repo_root / ".forge" / "worktrees"
    managed_root.mkdir(parents=True, exist_ok=True)
    target_dir = (managed_root / slug).resolve()
    # Guard against path escape
    target_dir.relative_to(managed_root.resolve())
    if target_dir.exists():
        raise ValueError(f"Worktree '{slug}' already exists at {target_dir}.")

    # Never implicitly attach a new task to an older branch of the same name.
    rc, base, err = await _run_git(repo_root, "rev-parse", "--verify", "HEAD")
    if rc:
        raise ValueError(err or "The repository needs an initial commit.")
    exists, _, _ = await _run_git(repo_root, "show-ref", "--verify", "--quiet", f"refs/heads/{branch}")
    if exists == 0:
        branch = f"{branch}-{uuid.uuid4().hex[:8]}"
    rc, _, err = await _run_git(repo_root, "worktree", "add", "-b", branch, str(target_dir), base)
    if rc:
        raise RuntimeError(err or "git worktree add failed")

    _, head, _ = await _run_git(target_dir, "rev-parse", "--short", "HEAD")
    return WorktreeInfo(
        path=str(target_dir),
        branch=branch,
        head=head[:8],
        is_main=False,
        is_forge_managed=True,
        base_commit=base.strip(),
    )


async def remove_worktree(workspace: Path, worktree_path: str, *, force: bool = False) -> dict[str, Any]:
    repo_root = await resolve_git_root(workspace)
    if repo_root is None:
        raise ValueError("Current workspace is not inside a Git repository.")

    managed_root = (repo_root / ".forge" / "worktrees").resolve()
    target = Path(worktree_path).resolve()
    if target == managed_root:
        raise PermissionError("Cannot remove the managed worktrees root directory itself.")
    try:
        target.relative_to(managed_root)
    except ValueError as exc:
        raise PermissionError("Only Forge-managed worktrees under .forge/worktrees/ can be removed.") from exc

    if not target.exists():
        await _run_git(repo_root, "worktree", "prune")
        return {"removed": str(target), "status": "removed", "pruned": True}

    if not force:
        rc, changes, err = await _run_git(target, "status", "--porcelain", "--untracked-files=all")
        if rc or changes:
            raise ValueError(f"工作树有未保存文件或无法核对状态，请先保存。{(changes or err)[:500]}")
    args = ["worktree", "remove"]
    if force:
        args.append("--force")
    args.append(str(target))
    rc, _, err = await _run_git(repo_root, *args)
    if rc != 0 and not force:
        # Git worktree remove may still complain if only gitignored build caches (e.g. __pycache__) remain;
        # we already verified `git status --porcelain --untracked-files=all` has zero dirty/untracked files.
        rc_recheck, changes_recheck, _ = await _run_git(
            target, "status", "--porcelain", "--untracked-files=all"
        )
        if rc_recheck == 0 and not changes_recheck:
            rc, _, err = await _run_git(repo_root, "worktree", "remove", "--force", str(target))
    if rc != 0:
        raise RuntimeError(err or "git worktree remove failed")
    return {"removed": str(target), "status": "removed"}
