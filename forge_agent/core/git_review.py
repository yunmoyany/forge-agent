"""Build a scoped Git review and commit only explicitly reviewed paths."""
from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
from pathlib import Path
from typing import Callable

from forge_agent.core.diff_hunks import parse_diff_hunks

_commit_locks: dict[Path, asyncio.Lock] = {}


async def review(ws: Path, root: Path, git: Callable, denied: Callable) -> dict:
    async def run(*args: str) -> str:
        rc, out, err = await git(ws, "--literal-pathspecs", *args)
        if rc:
            raise ValueError(err.strip() or "无法读取 Git 变更")
        return out

    rc, head, _ = await git(ws, "rev-parse", "--verify", "HEAD")
    rc_top, top_out, _ = await git(ws, "rev-parse", "--show-toplevel")
    ws_resolved = ws.resolve()
    wt_root = Path(top_out.strip()).resolve() if (rc_top == 0 and top_out.strip()) else root.resolve()
    rows = await run("status", "--porcelain=v1", "--no-renames", "-z", "-uall", "--", ".")
    files = []
    versions = []
    prefix = ws_resolved.relative_to(wt_root) if ws_resolved.is_relative_to(wt_root) else ws.relative_to(root)
    for row in rows.split("\0"):
        if not row:
            continue
        flags, name = row[:2], row[3:]
        path = Path(name)
        if not path.is_relative_to(prefix):
            continue
        rel = path.relative_to(prefix).as_posix()
        if denied(name) or denied(rel):
            continue
        target = ws / rel
        status = flags.strip()
        reason = ""
        if target.is_symlink() or not target.resolve().is_relative_to(ws) or target.is_dir():
            reason = "链接或子仓库请使用 Git 单独审查"
        elif flags not in {" M", " D", "M ", "D ", "A ", "??"}:
            reason = "包含混合暂存或冲突，请先用 Git 拆分"
        elif target.exists() and target.stat().st_size > 1_000_000:
            reason = "超过预览大小限制，请用 Git 审查"
        data = None if reason or not target.exists() else target.read_bytes()
        diff = ""
        if not reason:
            if status == "??" or rc:
                try:
                    text = (data or b"").decode("utf-8")
                    if "\0" in text:
                        raise ValueError
                    diff = "".join(difflib.unified_diff([], text.splitlines(True), "/dev/null", rel))
                except ValueError:
                    reason = "无法预览二进制文件，请用 Git 审查"
            else:
                numstat = await run(
                    "diff", "--numstat", "--no-ext-diff", "--no-textconv", "--no-renames",
                    "--relative", "HEAD", "--", rel,
                )
                is_binary = any(
                    line.startswith("-\t-\t") for line in numstat.splitlines() if line
                )
                diff = await run("diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                                 "--relative", "HEAD", "--", rel)
                if is_binary:
                    reason = "无法预览二进制文件，请用 Git 审查"
        versions.append([rel, flags, reason, hashlib.sha256(data).hexdigest() if data is not None else None,
                         hashlib.sha256(diff.encode()).hexdigest()])
        hunks = [] if status == "??" else [h.to_dict() for h in parse_diff_hunks(diff)]
        files.append(dict(path=rel, status=status, diff=diff, blocked=reason,
                          added=sum(line.startswith("+") and not line.startswith("+++ ") for line in diff.splitlines()),
                          removed=sum(line.startswith("-") and not line.startswith("--- ") for line in diff.splitlines()),
                          checkpoint_id=None, hunks=hunks))
    payload = json.dumps([str(ws), head, versions], ensure_ascii=False).encode()
    return dict(workspace=str(ws), source="git", is_git_repo=True, files=files,
                preview_id=hashlib.sha256(payload).hexdigest())


async def commit(ws: Path, root: Path, request, git: Callable, denied: Callable) -> str:
    async with _commit_locks.setdefault(root, asyncio.Lock()):
        current = await review(ws, root, git, denied)
        if request.preview_id != current["preview_id"]:
            raise ValueError("预览已失效，请刷新并重新核对变更")
        allowed = {f["path"]: f["status"] for f in current["files"] if not f["blocked"]}
        paths = list(dict.fromkeys(request.paths))
        if not paths or not set(paths).issubset(allowed) or not request.message.strip():
            raise ValueError("请填写说明并仅选择可提交的文件")
        new = [p for p in paths if allowed[p] == "??"]
        # --only keeps unrelated staged entries intact. Intent-to-add lets Git
        # recognize new files without staging their contents in the real index.
        if new:
            rc, _, err = await git(ws, "--literal-pathspecs", "add", "-N", "--", *new)
            if rc:
                raise ValueError(err.strip() or "无法准备新文件")
        committed = False
        try:
            rc, out, err = await git(ws, "--literal-pathspecs", "commit", "--only",
                                     "-m", request.message.strip(), "--", *paths, timeout=30)
            if rc:
                raise ValueError(err.strip() or out.strip() or "Git 提交失败")
            committed = True
            return out.strip()
        finally:
            if new and not committed:
                await git(ws, "--literal-pathspecs", "rm", "--cached", "--quiet", "--ignore-unmatch", "--", *new)
