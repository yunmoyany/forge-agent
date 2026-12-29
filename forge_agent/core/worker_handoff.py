"""v0.54 Worker Handoff & Change Protection Engine (W1-W4).

Safely bridges isolated Worker Git Worktrees back into a developer's active main workspace:
- W1: Persists the handoff baseline (base_commit, changed paths, file hashes, unified patch,
      and worktree verification results) and re-compares live main-workspace state on return.
- W2: Produces a content-bound conflict preview distinguishing `clean`, `conflict` (with per-hunk
      clean/conflict classification), `deleted`, `renamed`, `already_applied`, and `blocked`,
      allowing selective adoption by file or by non-overlapping hunk.
- W3: Saves an undo snapshot before modifying a single byte, never mutates `.git/index` or
      unselected files, invalidates stale worktree verification on adopt, supports safe undo
      (guarding post-adopt edits), and re-runs agreed checks on the final main workspace.
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from forge_agent.core.diff_hunks import (
    apply_selected_hunks,
    classify_hunk_against_text,
    parse_diff_hunks,
)
from forge_agent.core.post_hooks import PostToolHookRunner
from forge_agent.core.shadow_git import capture_workspace_snapshot
from forge_agent.core.verification import workspace_revision
from forge_agent.sandbox.base import SandboxBackend, resolve_safe_path
from forge_agent.sandbox.worktree import _run_git, resolve_git_root, resolve_worktree_root
from forge_agent.storage.store import SessionStore

_MAX_HANDOFF_FILE_BYTES = 1_000_000
_IGNORED_PREFIXES = (".forge/", ".git/", "__pycache__/", ".pytest_cache/", ".ruff_cache/", ".mypy_cache/")
_HANDOFF_LOCKS: dict[str, asyncio.Lock] = {}


def _get_handoff_lock(workspace: Path) -> asyncio.Lock:
    key = str(workspace.resolve())
    lock = _HANDOFF_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _HANDOFF_LOCKS[key] = lock
    return lock


def _sha256_bytes(data: bytes | None) -> str | None:
    if data is None:
        return None
    return hashlib.sha256(data).hexdigest()


def _sha256_canonical(raw: bytes | None, text: str | None, is_binary: bool) -> str | None:
    """Hash text files with normalized LF so Windows `core.autocrlf=true` never causes false conflicts."""
    if raw is None:
        return None
    if is_binary or text is None:
        return hashlib.sha256(raw).hexdigest()
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def _strip_dot_slash(rel: str) -> str:
    norm = rel.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _is_secret_rel(rel: str) -> bool:
    from forge_agent.core.hooks import matches_denied_secret_path

    norm = _strip_dot_slash(rel)
    if not norm:
        return False
    stripped = norm.rstrip(". ")
    return bool(matches_denied_secret_path(norm) or matches_denied_secret_path(stripped))


def _is_ignored_rel(rel: str) -> bool:
    norm = _strip_dot_slash(rel)
    if not norm:
        return True
    if any(norm.startswith(pref) or f"/{pref}" in f"/{norm}" for pref in _IGNORED_PREFIXES):
        return True
    if norm.endswith((".pyc", ".pyo")):
        return True
    if _is_secret_rel(norm):
        return True
    return False


def _decode_utf8_if_text(raw: bytes | None) -> tuple[str | None, bool]:
    """Return `(decoded_text, is_binary)`."""
    if raw is None:
        return None, False
    if b"\x00" in raw[:8192]:
        return None, True
    try:
        return raw.decode("utf-8"), False
    except UnicodeDecodeError:
        return None, True


def _build_single_file_diff(old_path: str, new_path: str, base_text: str | None, worker_text: str | None) -> str:
    base_lines = [] if base_text is None else base_text.replace("\r\n", "\n").splitlines(keepends=True)
    worker_lines = [] if worker_text is None else worker_text.replace("\r\n", "\n").splitlines(keepends=True)
    fromfile = "/dev/null" if base_text is None else f"a/{old_path}"
    tofile = "/dev/null" if worker_text is None else f"b/{new_path}"
    diff_lines = list(difflib.unified_diff(base_lines, worker_lines, fromfile=fromfile, tofile=tofile, n=3))
    if not diff_lines:
        return ""
    header = [f"diff --git a/{old_path} b/{new_path}\n"]
    if base_text is None:
        header.append("new file mode 100644\n")
    elif worker_text is None:
        header.append("deleted file mode 100644\n")
    elif old_path != new_path:
        header.append(f"rename from {old_path}\n")
        header.append(f"rename to {new_path}\n")
    return "".join(header + diff_lines)


def _clear_readonly(path: Path) -> None:
    try:
        if path.exists():
            st = path.stat()
            if not (st.st_mode & stat.S_IWUSR):
                path.chmod(st.st_mode | stat.S_IWUSR)
    except OSError:
        pass


def _atomic_write_file(path: Path, text: str | None) -> None:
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
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fh:
        tmp = Path(fh.name)
    try:
        tmp.write_bytes(text.encode("utf-8"))
        os.replace(tmp, path)
        if orig_mode is not None:
            try:
                path.chmod(orig_mode)
            except OSError:
                pass
    finally:
        _clear_readonly(tmp)
        tmp.unlink(missing_ok=True)


def _atomic_write_bytes(path: Path, raw: bytes | None) -> None:
    if raw is None:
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
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fh:
        tmp = Path(fh.name)
    try:
        tmp.write_bytes(raw)
        os.replace(tmp, path)
        if orig_mode is not None:
            try:
                path.chmod(orig_mode)
            except OSError:
                pass
    finally:
        _clear_readonly(tmp)
        tmp.unlink(missing_ok=True)


async def _workspace_git_prefix(ws: Path) -> str:
    """Return POSIX relative prefix of `ws` inside its worktree toplevel ('' when at toplevel)."""
    wt_top = await resolve_worktree_root(ws)
    if wt_top is None:
        return ""
    ws_res = ws.resolve()
    try:
        rel = ws_res.relative_to(wt_top).as_posix()
    except ValueError:
        return ""
    return "" if rel in {"", "."} else rel.rstrip("/")


def _strip_workspace_prefix(repo_rel: str, prefix: str) -> str | None:
    """Strip worktree-relative `prefix` from a git-reported path; return None if outside `prefix`."""
    norm = repo_rel.replace("\\", "/").lstrip("/")
    if not prefix:
        return norm
    head = prefix + "/"
    if norm.startswith(head):
        return norm[len(head) :]
    return None


def _join_workspace_prefix(ws_rel: str, prefix: str) -> str:
    norm = ws_rel.replace("\\", "/").lstrip("/")
    return f"{prefix}/{norm}" if prefix else norm


async def _git_show_bytes(cwd: Path, commit: str, rel_path: str) -> bytes | None:
    """Read exact raw bytes of `rel_path` at `commit` via `git show`."""
    proc = await asyncio.create_subprocess_exec(
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "show",
        f"{commit}:{rel_path}",
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=10.0)
    finally:
        tr = getattr(proc, "_transport", None)
        if tr is not None:
            try:
                tr.close()
            except Exception:
                pass
    if proc.returncode != 0:
        return None
    return out_b


async def _git_raw_stdout(cwd: Path, *args: str, timeout: float = 12.0) -> tuple[int, str, str]:
    """Run git preserving exact raw stdout (critical for `-z` NUL-delimited output)."""
    proc = await asyncio.create_subprocess_exec(
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.quotepath=false",
        "-c",
        "core.fsmonitor=false",
        "--literal-pathspecs",
        *args,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    finally:
        tr = getattr(proc, "_transport", None)
        if tr is not None:
            try:
                tr.close()
            except Exception:
                pass
    return (
        proc.returncode if proc.returncode is not None else -1,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
    )


def _parse_name_status_z(raw: str) -> list[tuple[str, str, str]]:
    """Parse `git diff -M --name-status -z` into `[(code, old_path, new_path)]`."""
    tokens = [t for t in raw.split("\0") if t != ""]
    items: list[tuple[str, str, str]] = []
    i = 0
    n = len(tokens)
    while i < n:
        code = tokens[i]
        i += 1
        if not code:
            continue
        if code.startswith(("R", "C")):
            if i + 1 >= n:
                break
            old_p, new_p = tokens[i], tokens[i + 1]
            i += 2
            items.append((code[0], old_p, new_p))
        else:
            if i >= n:
                break
            p = tokens[i]
            i += 1
            items.append((code[0], p, p))
    return items


def _parse_porcelain_z(raw: str) -> dict[str, str]:
    """Parse `git status --porcelain=v1 -z -uall --no-renames` into `{rel_path: XY_flags}`."""
    out: dict[str, str] = {}
    for entry in raw.split("\0"):
        if len(entry) < 4:
            continue
        flags = entry[:2]
        path = entry[3:].replace("\\", "/")
        out[path] = flags
    return out


def _git_flag_label(flags: str) -> str:
    if not flags or flags == "  ":
        return "clean"
    if flags == "??":
        return "untracked"
    x, y = flags[0], flags[1]
    if x != " " and y != " ":
        return "mixed_staged_unstaged"
    if x != " ":
        return "staged"
    return "unstaged"


def _safe_read_regular_bytes(root: Path, rel: str) -> tuple[bytes | None, bool, str]:
    """Read file bytes safely, rejecting symlinks, path escapes, dirs, and oversized files.

    Returns `(raw_bytes_or_None_if_absent, exists, block_reason)`.
    """
    try:
        target = resolve_safe_path(root, rel)
    except PermissionError:
        return None, False, "路径越界"
    raw_path = root / rel
    # Check intermediate symlinks
    cur = root.resolve()
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return None, True, "符号链接请手动处理"
    if not raw_path.exists():
        return None, False, ""
    if raw_path.is_dir():
        return None, True, "目标路径是目录"
    try:
        st = target.stat()
    except OSError as exc:
        return None, True, f"无法读取文件状态: {exc}"
    if st.st_nlink > 1:
        return None, True, "硬链接文件请手动处理"
    if st.st_size > _MAX_HANDOFF_FILE_BYTES:
        return None, True, "超过 1 MB 预览大小限制"
    try:
        return target.read_bytes(), True, ""
    except OSError as exc:
        return None, True, f"无法读取文件: {exc}"


# ==================== W1: CAPTURE & PERSIST WORKER HANDOFF BASELINE ====================


async def capture_worker_handoff(
    *,
    store: SessionStore,
    session_id: str,
    run_id: str,
    subagent_id: str,
    main_workspace: Path,
    worktree_path: Path,
    worktree_branch: str,
    base_commit: str,
    worker_status: str,
    worker_verification: list[dict[str, Any]] | None = None,
    task_id: str = "",
    task_prompt: str = "",
    retry_of: str = "",
) -> dict[str, Any]:
    """Inspect a completed Worker worktree against `base_commit` and persist its W1 handoff baseline."""
    main_ws = main_workspace.resolve()
    wt_root = worktree_path.resolve()

    main_prefix = await _workspace_git_prefix(main_ws)
    wt_prefix = await _workspace_git_prefix(wt_root)
    if not wt_prefix and main_prefix and (wt_root / main_prefix).is_dir():
        effective_wt_root = (wt_root / main_prefix).resolve()
        effective_prefix = main_prefix
    else:
        effective_wt_root = wt_root
        effective_prefix = wt_prefix

    resolved_base = base_commit.strip()
    if not resolved_base:
        rc, out, _ = await _run_git(effective_wt_root, "rev-parse", "--verify", "HEAD")
        resolved_base = out.strip() if rc == 0 else ""

    # Collect tracked diffs (committed + uncommitted in worker tree) against base_commit
    entries_by_path: dict[str, tuple[str, str, str]] = {}  # new_path -> (change_type, old_path, new_path)
    if resolved_base:
        rc, ns_out, _ = await _git_raw_stdout(
            effective_wt_root, "diff", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z", resolved_base
        )
        if rc == 0 and ns_out:
            for code, old_p, new_p in _parse_name_status_z(ns_out):
                old_norm = _strip_workspace_prefix(old_p, effective_prefix)
                new_norm = _strip_workspace_prefix(new_p, effective_prefix)
                if old_norm is None and new_norm is None:
                    continue
                if code == "R":
                    if old_norm is None and new_norm is not None:
                        ctype, old_norm = "added", new_norm
                    elif new_norm is None and old_norm is not None:
                        ctype, new_norm = "deleted", old_norm
                    else:
                        ctype = "renamed"
                else:
                    if new_norm is None:
                        continue
                    old_norm = old_norm or new_norm
                    ctype = {"A": "added", "M": "modified", "D": "deleted", "C": "added"}.get(code, "modified")
                if (
                    _is_ignored_rel(new_norm)
                    or _is_ignored_rel(old_norm)
                    or _is_secret_rel(new_norm)
                    or _is_secret_rel(old_norm)
                ):
                    continue
                entries_by_path[new_norm] = (ctype, old_norm, new_norm)

    # Also capture untracked files newly created inside the worker worktree
    rc_st, st_out, _ = await _git_raw_stdout(
        effective_wt_root, "status", "--porcelain=v1", "-z", "-uall", "--no-renames"
    )
    if rc_st == 0 and st_out:
        for raw_rel, flags in _parse_porcelain_z(st_out).items():
            rel = _strip_workspace_prefix(raw_rel, effective_prefix)
            if rel and flags == "??" and not _is_ignored_rel(rel) and rel not in entries_by_path:
                entries_by_path[rel] = ("added", rel, rel)

    files: list[dict[str, Any]] = []
    patch_chunks: list[str] = []
    changed_paths: list[str] = []

    for new_p in sorted(entries_by_path):
        ctype, old_p, dst_p = entries_by_path[new_p]
        base_bytes = (
            await _git_show_bytes(effective_wt_root, resolved_base, _join_workspace_prefix(old_p, effective_prefix))
            if (resolved_base and ctype != "added")
            else None
        )
        worker_bytes: bytes | None = None
        worker_block = ""
        if ctype != "deleted":
            worker_bytes, _, worker_block = _safe_read_regular_bytes(effective_wt_root, dst_p)

        base_text, base_bin = _decode_utf8_if_text(base_bytes)
        worker_text, worker_bin = _decode_utf8_if_text(worker_bytes)
        is_binary = base_bin or worker_bin or bool(worker_block)

        diff_text = ""
        hunks_list: list[dict[str, Any]] = []
        if not is_binary:
            diff_text = _build_single_file_diff(old_p, dst_p, base_text, worker_text)
            if diff_text:
                patch_chunks.append(diff_text)
                hunks_list = [h.to_dict() for h in parse_diff_hunks(diff_text)]

        changed_paths.append(dst_p)
        files.append(
            {
                "path": dst_p,
                "old_path": old_p,
                "change_type": ctype,
                "base_sha256": _sha256_canonical(base_bytes, base_text, base_bin),
                "worker_sha256": _sha256_canonical(worker_bytes, worker_text, worker_bin),
                "base_content": None if is_binary else base_text,
                "worker_content": None if is_binary else worker_text,
                "is_binary": is_binary,
                "block_reason": worker_block,
                "diff": diff_text,
                "hunks": hunks_list,
            }
        )

    worker_rev = await workspace_revision(wt_root)
    return store.record_worker_handoff(
        session_id=session_id,
        run_id=run_id,
        subagent_id=subagent_id,
        main_workspace=str(main_ws),
        worktree_path=str(wt_root),
        worktree_branch=worktree_branch,
        base_commit=resolved_base,
        changed_paths=changed_paths,
        files=files,
        patch_text="".join(patch_chunks),
        worker_status=worker_status,
        worker_verification=worker_verification or [],
        worker_revision=worker_rev,
        task_id=task_id,
        task_prompt=task_prompt,
        retry_of=retry_of,
    )


# ==================== W2: LIVE MAIN-WORKSPACE CONFLICT PREVIEW ====================


async def _detect_main_renames(
    main_ws: Path,
    base_commit: str,
    porcelain: dict[str, str],
    ws_prefix: str = "",
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Detect user renames in `main_ws` since `base_commit` via Git rename detection + untracked content hash match."""
    git_renames: dict[str, str] = {}
    if base_commit:
        # Compare base_commit vs current main HEAD (committed renames) and vs working tree (staged/unstaged renames)
        for diff_args in (
            ("diff", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z", base_commit, "HEAD"),
            ("diff", "--no-ext-diff", "--no-textconv", "-M", "--name-status", "-z", base_commit),
            ("diff", "--no-ext-diff", "--no-textconv", "-M", "--cached", "--name-status", "-z"),
        ):
            rc, out, _ = await _git_raw_stdout(main_ws, *diff_args)
            if rc == 0 and out:
                for code, old_p, new_p in _parse_name_status_z(out):
                    if code == "R":
                        old_ws = _strip_workspace_prefix(old_p, ws_prefix)
                        new_ws = _strip_workspace_prefix(new_p, ws_prefix)
                        if old_ws and new_ws:
                            git_renames[old_ws] = new_ws

    # Index untracked / newly added files in main_ws by canonical sha256 to catch plain `mv` renames not yet staged
    new_hash_to_paths: dict[str, list[str]] = {}
    for rel, flags in porcelain.items():
        if flags in {"??", "A ", "AM"} and not _is_ignored_rel(rel):
            raw, exists, block = _safe_read_regular_bytes(main_ws, rel)
            if exists and not block and raw is not None:
                txt, is_b = _decode_utf8_if_text(raw)
                h = _sha256_canonical(raw, txt, is_b)
                if h:
                    new_hash_to_paths.setdefault(h, []).append(rel)
    return git_renames, new_hash_to_paths


async def _build_preview_unlocked(main_ws: Path, handoff: dict[str, Any]) -> dict[str, Any]:
    main_prefix = await _workspace_git_prefix(main_ws)
    rc_head, main_head, _ = await _run_git(main_ws, "rev-parse", "--verify", "HEAD")
    main_head_sha = main_head.strip() if rc_head == 0 else ""

    rc_st, st_out, _ = await _git_raw_stdout(main_ws, "status", "--porcelain=v1", "-z", "-uall", "--no-renames")
    raw_porcelain = _parse_porcelain_z(st_out) if rc_st == 0 else {}
    porcelain: dict[str, str] = {}
    for raw_rel, flags in raw_porcelain.items():
        stripped = _strip_workspace_prefix(raw_rel, main_prefix)
        if stripped:
            porcelain[stripped] = flags
    git_renames, new_hash_to_paths = await _detect_main_renames(
        main_ws, handoff.get("base_commit", ""), porcelain, ws_prefix=main_prefix
    )

    main_revision = await workspace_revision(main_ws)
    preview_files: list[dict[str, Any]] = []
    fingerprint_items: list[Any] = [handoff["id"], main_head_sha, main_revision, sorted(porcelain.items())]
    counts = {"clean": 0, "conflict": 0, "deleted": 0, "renamed": 0, "already_applied": 0, "blocked": 0}

    for entry in handoff.get("files", []):
        dst_p = str(entry["path"])
        old_p = str(entry.get("old_path") or dst_p)
        ctype = str(entry.get("change_type") or "modified")
        base_sha = entry.get("base_sha256")
        worker_sha = entry.get("worker_sha256")
        is_binary = bool(entry.get("is_binary"))
        diff_text = str(entry.get("diff") or "")

        dst_bytes, dst_exists, dst_block = _safe_read_regular_bytes(main_ws, dst_p)
        dst_text, dst_bin = _decode_utf8_if_text(dst_bytes)
        dst_sha = _sha256_canonical(dst_bytes, dst_text, dst_bin)
        if old_p == dst_p:
            old_bytes, old_exists, old_block = dst_bytes, dst_exists, dst_block
            old_sha = dst_sha
        else:
            old_bytes, old_exists, old_block = _safe_read_regular_bytes(main_ws, old_p)
            old_text, old_bin = _decode_utf8_if_text(old_bytes)
            old_sha = _sha256_canonical(old_bytes, old_text, old_bin)

        main_git_flags = porcelain.get(dst_p) or (porcelain.get(old_p) if old_p != dst_p else "") or ""
        main_git_state = _git_flag_label(main_git_flags)

        status = "clean"
        reason = ""
        renamed_to = ""
        can_adopt_file = False
        evaluated_hunks: list[dict[str, Any]] = []
        adoptable_hunks: list[int] = []

        if is_binary or dst_block or old_block:
            status = "blocked"
            reason = entry.get("block_reason") or dst_block or old_block or "二进制或受限文件，需手动合并"
        elif ctype == "added":
            if not dst_exists:
                status = "clean"
                can_adopt_file = True
            elif dst_sha == worker_sha:
                status = "already_applied"
                reason = "主工作区已包含相同内容"
            else:
                status = "conflict"
                reason = (
                    "主工作区存在同名未跟踪草稿，禁止静默覆盖"
                    if main_git_state == "untracked"
                    else "主工作区已存在不同内容的同名文件"
                )
        elif ctype == "deleted":
            if not old_exists:
                status = "already_applied"
                reason = "主工作区文件已删除"
            elif old_sha == base_sha:
                status = "clean"
                can_adopt_file = True
            else:
                status = "conflict"
                reason = "主工作区对该文件有本地改动，禁止直接删除"
        elif ctype == "renamed":
            if not old_exists and dst_exists and dst_sha == worker_sha:
                status = "already_applied"
                reason = "主工作区已完成相同改名与修改"
            elif not old_exists:
                target_ren = git_renames.get(old_p, "")
                if not target_ren and base_sha and new_hash_to_paths.get(base_sha):
                    target_ren = new_hash_to_paths[base_sha][0]
                if target_ren:
                    status = "renamed"
                    renamed_to = target_ren
                    reason = f"主工作区已将 {old_p} 改名为 {target_ren}"
                else:
                    status = "deleted"
                    reason = f"主工作区已删除原文件 {old_p}"
            elif dst_exists and dst_p != old_p:
                status = "conflict"
                reason = f"主工作区目标路径 {dst_p} 已存在文件"
            elif old_sha != base_sha:
                status = "conflict"
                reason = f"主工作区已修改原文件 {old_p}"
            else:
                status = "clean"
                can_adopt_file = True
        else:  # modified
            if not dst_exists:
                target_ren = git_renames.get(dst_p, "")
                if not target_ren and base_sha and new_hash_to_paths.get(base_sha):
                    target_ren = new_hash_to_paths[base_sha][0]
                if target_ren:
                    status = "renamed"
                    renamed_to = target_ren
                    reason = f"主工作区文件已改名为 {target_ren}"
                else:
                    status = "deleted"
                    reason = "主工作区文件已删除"
            elif dst_sha == worker_sha:
                status = "already_applied"
                reason = "主工作区已包含相同改动"
            elif dst_sha == base_sha:
                status = "clean"
                can_adopt_file = True
            else:
                status = "conflict"
                reason = "与主工作区用户改动重叠"

        # Evaluate hunk-level status for modified text files that exist in main workspace
        if ctype == "modified" and not is_binary and dst_exists and dst_bytes is not None and diff_text:
            main_text, main_is_bin = _decode_utf8_if_text(dst_bytes)
            if not main_is_bin and main_text is not None:
                parsed = parse_diff_hunks(diff_text)
                for h in parsed:
                    h_status = "clean" if status == "clean" else classify_hunk_against_text(main_text, h)
                    h_dict = h.to_dict()
                    h_dict["status"] = h_status
                    evaluated_hunks.append(h_dict)
                    if h_status == "clean":
                        adoptable_hunks.append(h.index)
        else:
            for h_raw in entry.get("hunks", []):
                h_dict = dict(h_raw)
                h_dict["status"] = status
                evaluated_hunks.append(h_dict)

        counts[status] = counts.get(status, 0) + 1
        fingerprint_items.append([dst_p, old_p, status, dst_sha, old_sha, main_git_flags, adoptable_hunks])
        preview_files.append(
            {
                "path": dst_p,
                "old_path": old_p,
                "change_type": ctype,
                "status": status,
                "reason": reason,
                "renamed_to": renamed_to,
                "can_adopt_file": can_adopt_file,
                "adoptable_hunks": adoptable_hunks,
                "main_git_status": main_git_state,
                "main_git_flags": main_git_flags,
                "base_sha256": base_sha,
                "worker_sha256": worker_sha,
                "main_sha256": dst_sha,
                "diff": diff_text,
                "hunks": evaluated_hunks,
            }
        )

    preview_id = hashlib.sha256(
        json.dumps(fingerprint_items, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    return {
        "handoff_id": handoff["id"],
        "status": handoff["status"],
        "base_commit": handoff.get("base_commit", ""),
        "main_head": main_head_sha,
        "head_moved": bool(handoff.get("base_commit") and main_head_sha and handoff["base_commit"] != main_head_sha),
        "preview_id": preview_id,
        "counts": counts,
        "files": preview_files,
        "worker_status": handoff.get("worker_status", ""),
        "worker_verification": handoff.get("worker_verification", []),
        "worker_verification_stale": bool(handoff.get("worker_verification_stale")),
        "acceptance_status": handoff.get("acceptance_status", "stale"),
    }


async def preview_worker_handoff(main_workspace: Path, handoff: dict[str, Any]) -> dict[str, Any]:
    """Compute a live, content-bound conflict preview of `handoff` against `main_workspace`."""
    main_ws = main_workspace.resolve()
    async with _get_handoff_lock(main_ws):
        return await _build_preview_unlocked(main_ws, handoff)


# ==================== W3: SELECTIVE ADOPT, UNDO SNAPSHOT & MANDATORY RE-VERIFICATION ====================


async def adopt_worker_handoff(
    *,
    store: SessionStore,
    main_workspace: Path,
    handoff_id: str,
    preview_id: str,
    selected_paths: list[str] | None = None,
    selected_hunks: dict[str, list[int]] | None = None,
    sandbox: SandboxBackend | None = None,
    verifier: PostToolHookRunner | None = None,
    run_verification: bool = True,
) -> dict[str, Any]:
    """Selectively adopt reviewed files or non-overlapping hunks with pre-adopt undo snapshot and re-verification.

    Guarantees:
    - Zero silent overwrite (rejects stale `preview_id`, conflicts, deleted/renamed/blocked paths, or conflicting hunks).
    - Zero mutation of unselected files or Git staging index (`.git/index`).
    - Pre-adopt undo snapshot persisted BEFORE touching disk.
    - Old worktree verification immediately marked stale; final checks execute on the merged main workspace.
    - Zero LLM calls -> zero duplicate billing.
    """
    main_ws = main_workspace.resolve()
    file_paths = list(dict.fromkeys(p.replace("\\", "/") for p in (selected_paths or [])))
    hunk_map = {
        k.replace("\\", "/"): sorted(set(int(i) for i in v))
        for k, v in (selected_hunks or {}).items()
        if v
    }
    if not file_paths and not hunk_map:
        raise ValueError("请至少选择一个文件或修改块后再采纳。")
    overlap = set(file_paths) & set(hunk_map)
    if overlap:
        raise ValueError(f"同一文件不能同时按整文件和按修改块选择: {', '.join(sorted(overlap))}")

    async with _get_handoff_lock(main_ws):
        handoff = store.get_worker_handoff(handoff_id)
        if handoff is None:
            raise KeyError(f"Worker handoff '{handoff_id}' not found.")
        if handoff["status"] not in {"pending", "undone"}:
            raise ValueError(f"交接记录状态为 '{handoff['status']}'，不能重复采纳。")
        preview = await _build_preview_unlocked(main_ws, handoff)
        if preview_id != preview["preview_id"]:
            raise ValueError("主工作区状态已变化，预览已过期，请重新预览后再采纳。")

        by_path_prev = {f["path"]: f for f in preview["files"]}
        by_path_entry = {f["path"]: f for f in handoff.get("files", [])}

        # Plan every disk write in memory before modifying a single byte!
        planned_writes: dict[str, str | None] = {}
        pre_adopt_state: dict[str, dict[str, Any]] = {}

        def _record_pre(rel: str) -> None:
            if rel in pre_adopt_state:
                return
            raw, exists, block = _safe_read_regular_bytes(main_ws, rel)
            if block:
                raise ValueError(f"文件 {rel} 不可安全写入: {block}")
            text, is_bin = _decode_utf8_if_text(raw)
            if is_bin:
                raise ValueError(f"文件 {rel} 为二进制文件，禁止自动写入")
            pre_adopt_state[rel] = {
                "existed": exists,
                "before_content": text if exists else None,
                "before_sha256": _sha256_canonical(raw, text, is_bin),
            }

        # 1. Validate whole-file selections (strictly `clean` only!)
        for rel in file_paths:
            pf = by_path_prev.get(rel)
            entry = by_path_entry.get(rel)
            if pf is None or entry is None:
                raise ValueError(f"未知的 Worker 改动文件: {rel}")
            if not pf["can_adopt_file"] or pf["status"] != "clean":
                raise ValueError(f"文件 {rel} 状态为 '{pf['status']}'（{pf['reason']}），禁止静默覆盖。")
            ctype = entry["change_type"]
            old_p = entry.get("old_path") or rel
            if ctype == "deleted":
                _record_pre(old_p)
                planned_writes[old_p] = None
            elif ctype == "renamed":
                _record_pre(old_p)
                _record_pre(rel)
                planned_writes[old_p] = None
                planned_writes[rel] = entry["worker_content"]
            else:  # added or modified
                _record_pre(rel)
                planned_writes[rel] = entry["worker_content"]

        # 2. Validate hunk-level selections (allowed on clean files or non-overlapping clean hunks in conflict files!)
        for rel, indices in hunk_map.items():
            pf = by_path_prev.get(rel)
            entry = by_path_entry.get(rel)
            if pf is None or entry is None:
                raise ValueError(f"未知的 Worker 改动文件: {rel}")
            if entry["change_type"] != "modified" or pf["status"] in {"deleted", "renamed", "blocked", "already_applied"}:
                raise ValueError(f"文件 {rel} 状态为 '{pf['status']}'，不支持按修改块采纳。")
            adoptable = set(pf.get("adoptable_hunks") or [])
            bad_indices = [i for i in indices if i not in adoptable]
            if bad_indices:
                raise ValueError(f"文件 {rel} 中修改块 {bad_indices} 与用户改动冲突或不可应用，已拒绝采纳。")
            _record_pre(rel)
            current_text = pre_adopt_state[rel]["before_content"]
            if current_text is None:
                raise ValueError(f"文件 {rel} 在主工作区不存在，无法应用修改块。")
            parsed_hunks = parse_diff_hunks(str(entry.get("diff") or ""))
            merged_text = apply_selected_hunks(current_text, parsed_hunks, indices)
            planned_writes[rel] = merged_text

        # 3. Capture pre-adopt Shadow Git undo snapshot BEFORE writing anything to disk
        before_tree = await capture_workspace_snapshot(main_ws)

        # 4. Execute planned atomic disk writes with compensation on failure
        written_rels: list[str] = []
        try:
            for rel, new_text in planned_writes.items():
                from forge_agent.core.hooks import matches_denied_secret_path

                target = resolve_safe_path(main_ws, rel)
                if _is_secret_rel(rel) or matches_denied_secret_path(rel, resolved_path=target):
                    raise ValueError(f"禁止通过 Worker 交接写入敏感凭据路径: {rel}")
                _atomic_write_file(target, new_text)
                written_rels.append(rel)
        except Exception:
            for rel in reversed(written_rels):
                st = pre_adopt_state[rel]
                try:
                    _atomic_write_file(resolve_safe_path(main_ws, rel), st["before_content"] if st["existed"] else None)
                except Exception:
                    pass
            raise

        # Record post-adopt canonical SHA-256 per touched path so undo refuses to clobber later user edits
        for rel in written_rels:
            raw_after, _, _ = _safe_read_regular_bytes(main_ws, rel)
            txt_after, bin_after = _decode_utf8_if_text(raw_after)
            pre_adopt_state[rel]["after_sha256"] = _sha256_canonical(raw_after, txt_after, bin_after)

        after_tree = await capture_workspace_snapshot(main_ws)
        undo_snap_id = ""
        if before_tree and after_tree:
            snap = store.record_workspace_snapshot(
                session_id=handoff["session_id"],
                run_id=handoff["run_id"],
                step=0,
                trigger_tool="worker_handoff_adopt",
                label=f"Worker 交接撤销快照 {handoff_id}",
                tree_sha=before_tree,
                after_tree=after_tree,
            )
            undo_snap_id = snap["id"]

        # 5. Mark old worktree verification EXPIRED (stale) immediately upon adoption (atomic CAS on status!)
        try:
            updated = store.update_worker_handoff(
                handoff_id,
                expected_statuses=("pending", "undone"),
                status="adopted",
                adopted_paths=sorted(written_rels),
                adopted_hunks=hunk_map,
                undo_snapshot_id=undo_snap_id,
                undo_state=pre_adopt_state,
                worker_verification_stale=True,
                acceptance_status="stale",
                final_verification=[],
                final_revision="",
            )
        except Exception:
            for rel in reversed(written_rels):
                st = pre_adopt_state[rel]
                try:
                    _atomic_write_file(
                        resolve_safe_path(main_ws, rel),
                        st["before_content"] if st["existed"] else None,
                    )
                except Exception:
                    pass
            raise

        # Invalidate session-level run_progress acceptance if it was previously verified
        prog = store.run_progress(handoff["session_id"])
        if prog and prog.get("acceptance") == "verified":
            store.record_progress(
                handoff["session_id"],
                prog["run_id"],
                prog["phase"],
                int(prog["step"]),
                tool=prog.get("tool", ""),
                acceptance="stale",
                revision="",
            )

    # 6. Mandatory re-verification on the FINAL main workspace (outside lock so hooks can run cleanly)
    final_verification: list[dict[str, Any]] = []
    acceptance_status = "stale"
    final_revision = ""
    if run_verification and verifier is not None and sandbox is not None:
        checks = await verifier.run_stop_hooks(workspace_root=main_ws, sandbox=sandbox)
        if checks:
            final_verification = [c.to_dict() for c in checks]
            all_passed = all(c.passed for c in checks)
            acceptance_status = "verified" if all_passed else "failed"
            final_revision = (checks[0].revision or await workspace_revision(main_ws)) if all_passed else ""
            store.add_trace(
                session_id=handoff["session_id"],
                run_id=handoff["run_id"],
                step=0,
                kind="hook",
                name="worker_handoff_reverify",
                status="ok" if all_passed else "blocked",
                latency_ms=sum(c.latency_ms for c in checks),
                metadata={
                    "handoff_id": handoff_id,
                    "hook_event": "Stop",
                    "results": final_verification,
                },
            )
            updated = store.update_worker_handoff(
                handoff_id,
                acceptance_status=acceptance_status,
                final_verification=final_verification,
                final_revision=final_revision,
            )

    return {
        "handoff": updated,
        "adopted_paths": sorted(written_rels),
        "adopted_hunks": hunk_map,
        "undo_snapshot_id": undo_snap_id,
        "worker_verification_stale": True,
        "acceptance_status": acceptance_status,
        "final_verification": final_verification,
        "final_revision": final_revision,
    }


async def undo_worker_handoff(
    *,
    store: SessionStore,
    main_workspace: Path,
    handoff_id: str,
) -> dict[str, Any]:
    """Undo a previously adopted Worker handoff without touching unselected files or Git index."""
    main_ws = main_workspace.resolve()

    async with _get_handoff_lock(main_ws):
        handoff = store.get_worker_handoff(handoff_id)
        if handoff is None:
            raise KeyError(f"Worker handoff '{handoff_id}' not found.")
        if handoff["status"] != "adopted":
            raise ValueError(f"交接记录状态为 '{handoff['status']}'，无需或无法撤销。")
        undo_state: dict[str, dict[str, Any]] = handoff.get("undo_state") or {}
        if not undo_state:
            raise ValueError("缺少采纳前快照状态，已停止撤销。")

        # Pre-flight verify every touched file still matches its post-adopt hash (never clobber later user edits!)
        post_adopt_bytes: dict[str, bytes | None] = {}
        for rel, st in undo_state.items():
            raw_now, exists_now, block = _safe_read_regular_bytes(main_ws, rel)
            if block:
                raise ValueError(f"文件 {rel} 无法核对状态: {block}")
            txt_now, bin_now = _decode_utf8_if_text(raw_now)
            if _sha256_canonical(raw_now, txt_now, bin_now) != st.get("after_sha256"):
                raise ValueError(f"文件 {rel} 在采纳后已被再次修改，已保留当前内容，请手动核对差异。")
            post_adopt_bytes[rel] = raw_now if exists_now else None

        restored_paths: list[str] = []
        try:
            for rel in sorted(undo_state):
                st = undo_state[rel]
                target = resolve_safe_path(main_ws, rel)
                _atomic_write_file(target, st["before_content"] if st.get("existed") else None)
                restored_paths.append(rel)

            updated = store.update_worker_handoff(
                handoff_id,
                expected_statuses=("adopted",),
                status="undone",
                worker_verification_stale=True,
                acceptance_status="stale",
                final_revision="",
            )
        except Exception:
            for rel in reversed(restored_paths):
                try:
                    _atomic_write_bytes(resolve_safe_path(main_ws, rel), post_adopt_bytes.get(rel))
                except Exception:
                    pass
            raise

        snap_id = handoff.get("undo_snapshot_id") or ""
        if snap_id:
            store.mark_workspace_snapshot_restored(snap_id)

        store.add_trace(
            session_id=handoff["session_id"],
            run_id=handoff["run_id"],
            step=0,
            kind="rollback",
            name=f"worker_handoff_undo:{handoff_id}",
            status="ok",
            metadata={"handoff_id": handoff_id, "restored_paths": restored_paths},
        )
        return {"handoff": updated, "restored_paths": restored_paths}


def reject_worker_handoff(*, store: SessionStore, handoff_id: str) -> dict[str, Any]:
    """Reject a pending Worker handoff without modifying any main-workspace files or Git index."""
    handoff = store.get_worker_handoff(handoff_id)
    if handoff is None:
        raise KeyError(f"Worker handoff '{handoff_id}' not found.")
    if handoff["status"] not in {"pending", "undone"}:
        raise ValueError(f"交接记录状态为 '{handoff['status']}'，不能拒绝。")
    updated = store.update_worker_handoff(
        handoff_id,
        expected_statuses=("pending", "undone"),
        status="rejected",
        worker_verification_stale=True,
        acceptance_status="rejected",
        final_revision="",
    )
    return {"handoff": updated}


async def reverify_worker_handoff(
    *,
    store: SessionStore,
    main_workspace: Path,
    handoff_id: str,
    sandbox: SandboxBackend,
    verifier: PostToolHookRunner,
) -> dict[str, Any]:
    """Re-execute agreed Stop checks on the current main workspace and bind revision evidence."""
    main_ws = main_workspace.resolve()
    handoff = store.get_worker_handoff(handoff_id)
    if handoff is None:
        raise KeyError(f"Worker handoff '{handoff_id}' not found.")
    checks = await verifier.run_stop_hooks(workspace_root=main_ws, sandbox=sandbox)
    if not checks:
        raise ValueError("请先在设置中配置 Stop 验收命令。")
    results = [c.to_dict() for c in checks]
    all_passed = all(c.passed for c in checks)
    acceptance_status = "verified" if all_passed else "failed"
    final_rev = (checks[0].revision or await workspace_revision(main_ws)) if all_passed else ""
    store.add_trace(
        session_id=handoff["session_id"],
        run_id=handoff["run_id"],
        step=0,
        kind="hook",
        name="worker_handoff_reverify",
        status="ok" if all_passed else "blocked",
        latency_ms=sum(c.latency_ms for c in checks),
        metadata={"handoff_id": handoff_id, "hook_event": "Stop", "results": results},
    )
    updated = store.update_worker_handoff(
        handoff_id,
        worker_verification_stale=True,
        acceptance_status=acceptance_status,
        final_verification=results,
        final_revision=final_rev,
    )
    return {
        "handoff": updated,
        "acceptance_status": acceptance_status,
        "final_verification": results,
        "final_revision": final_rev,
    }


async def enrich_handoff_current_acceptance(main_workspace: Path, handoff: dict[str, Any]) -> dict[str, Any]:
    """Attach live `current_acceptance`: downgrade `verified` to `stale` if main workspace changed since verification."""
    out = dict(handoff)
    acc = str(out.get("acceptance_status") or "stale")
    if acc == "verified":
        rev = str(out.get("final_revision") or "")
        cur_rev = await workspace_revision(main_workspace)
        out["current_acceptance"] = "verified" if (rev and cur_rev and rev == cur_rev) else "stale"
    else:
        out["current_acceptance"] = acc
    return out


class BatchHandoffConflictError(ValueError):
    """Raised when handoffs in a batch touch overlapping paths or conflict with the main workspace."""

    def __init__(self, message: str, *, overlapping_paths: dict[str, list[str]] | None = None) -> None:
        super().__init__(message)
        self.overlapping_paths: dict[str, list[str]] = overlapping_paths or {}


async def batch_adopt_worker_handoffs(
    *,
    store: SessionStore,
    main_workspace: Path,
    handoff_ids: list[str],
    sandbox: SandboxBackend | None = None,
    verifier: PostToolHookRunner | None = None,
    run_verification: bool = True,
    expected_session_id: str | None = None,
) -> dict[str, Any]:
    """Atomically adopt multiple non-overlapping Worker handoffs with one snapshot and one Stop re-verify.

    Guarantees:
    - All handoffs belong to the same session and are in `pending` or `undone` status.
    - Rejects with `BatchHandoffConflictError` (subclass of `ValueError`, mapped to HTTP 409) before
      touching disk if ANY two handoffs share a path or ANY file conflicts with the main workspace.
    - Captures ONE pre-adopt Shadow Git snapshot (`batch_snapshot_id`) before writing; rolls back ALL
      written paths if any write or DB update fails mid-batch; never touches unselected/untracked files
      or `.git/index`.
    - Runs configured Stop verification hooks ONCE after all files land and writes the unified
      `acceptance_status`, `final_verification`, and `final_revision` onto every adopted handoff.
    """
    main_ws = main_workspace.resolve()
    ordered_ids = list(dict.fromkeys(str(hid).strip() for hid in (handoff_ids or []) if str(hid).strip()))
    if not ordered_ids:
        raise ValueError("请至少提供一个待采纳的 Worker 交接 ID。")

    async with _get_handoff_lock(main_ws):
        handoffs: list[dict[str, Any]] = []
        session_id = ""
        for hid in ordered_ids:
            h = store.get_worker_handoff(hid)
            if h is None:
                raise KeyError(f"Worker handoff '{hid}' not found.")
            if expected_session_id and h["session_id"] != expected_session_id:
                raise KeyError(f"Worker handoff '{hid}' not found in session '{expected_session_id}'.")
            if not session_id:
                session_id = str(h["session_id"])
            elif h["session_id"] != session_id:
                raise ValueError("批量采纳的所有 Worker 交接必须属于同一会话。")
            if h["status"] not in {"pending", "undone"}:
                raise ValueError(f"交接记录 '{hid}' 状态为 '{h['status']}'，不能重复采纳。")
            if not h.get("files"):
                raise ValueError(f"交接记录 '{hid}' 不包含可采纳的文件改动。")
            handoffs.append(h)

        # 1. Cross-handoff path overlap detection (including rename/delete old_path)
        path_owners: dict[str, list[str]] = {}
        for h in handoffs:
            hid = str(h["id"])
            touched_in_h: set[str] = set()
            for entry in h.get("files", []):
                rel = str(entry.get("path") or "").replace("\\", "/")
                if rel:
                    touched_in_h.add(rel)
                old_p = str(entry.get("old_path") or "").replace("\\", "/")
                if old_p:
                    touched_in_h.add(old_p)
            for p in sorted(touched_in_h):
                path_owners.setdefault(p, []).append(hid)

        overlapping_paths = {p: owners for p, owners in sorted(path_owners.items()) if len(owners) > 1}
        if overlapping_paths:
            summary = "; ".join(f"{p} ({', '.join(owners)})" for p, owners in overlapping_paths.items())
            raise BatchHandoffConflictError(
                f"批量采纳检测到跨 Worker 文件路径重叠冲突，已拒绝写入主工作区: {summary}",
                overlapping_paths=overlapping_paths,
            )

        # 2. Preview every handoff against live main workspace and plan every write in memory first
        planned_writes: dict[str, str | None] = {}
        global_pre_state: dict[str, dict[str, Any]] = {}
        per_handoff_paths: dict[str, list[str]] = {}

        def _record_pre(rel: str) -> None:
            if rel in global_pre_state:
                return
            raw, exists, block = _safe_read_regular_bytes(main_ws, rel)
            if block:
                raise ValueError(f"文件 {rel} 不可安全写入: {block}")
            text, is_bin = _decode_utf8_if_text(raw)
            if is_bin:
                raise ValueError(f"文件 {rel} 为二进制文件，禁止自动写入")
            global_pre_state[rel] = {
                "existed": exists,
                "before_content": text if exists else None,
                "before_sha256": _sha256_canonical(raw, text, is_bin),
            }

        for h in handoffs:
            hid = str(h["id"])
            preview = await _build_preview_unlocked(main_ws, h)
            by_path_prev = {f["path"]: f for f in preview["files"]}
            h_rels: list[str] = []
            for entry in h.get("files", []):
                rel = str(entry.get("path") or "").replace("\\", "/")
                pf = by_path_prev.get(rel)
                if pf is None:
                    raise ValueError(f"交接 '{hid}' 中存在未知文件: {rel}")
                if not pf["can_adopt_file"] or pf["status"] != "clean":
                    raise BatchHandoffConflictError(
                        f"交接 '{hid}' 文件 {rel} 状态为 '{pf['status']}'（{pf['reason']}），禁止批量静默覆盖。"
                    )
                ctype = entry["change_type"]
                old_p = (entry.get("old_path") or rel).replace("\\", "/")
                if ctype == "deleted":
                    if _is_secret_rel(old_p):
                        raise ValueError(f"禁止通过 Worker 交接写入敏感凭据路径: {old_p}")
                    _record_pre(old_p)
                    planned_writes[old_p] = None
                    h_rels.append(old_p)
                elif ctype == "renamed":
                    for p_chk in (old_p, rel):
                        if _is_secret_rel(p_chk):
                            raise ValueError(f"禁止通过 Worker 交接写入敏感凭据路径: {p_chk}")
                        _record_pre(p_chk)
                    planned_writes[old_p] = None
                    planned_writes[rel] = entry["worker_content"]
                    h_rels.extend([old_p, rel])
                else:
                    if _is_secret_rel(rel):
                        raise ValueError(f"禁止通过 Worker 交接写入敏感凭据路径: {rel}")
                    _record_pre(rel)
                    planned_writes[rel] = entry["worker_content"]
                    h_rels.append(rel)
            per_handoff_paths[hid] = sorted(dict.fromkeys(h_rels))

        # 3. Capture ONE batch-level pre-adopt Shadow Git snapshot BEFORE touching disk
        before_tree = await capture_workspace_snapshot(main_ws)

        # 4. Execute all planned disk writes with full batch rollback on any failure
        written_rels: list[str] = []
        try:
            for rel, new_text in planned_writes.items():
                from forge_agent.core.hooks import matches_denied_secret_path

                target = resolve_safe_path(main_ws, rel)
                if _is_secret_rel(rel) or matches_denied_secret_path(rel, resolved_path=target):
                    raise ValueError(f"禁止通过 Worker 交接写入敏感凭据路径: {rel}")
                _atomic_write_file(target, new_text)
                written_rels.append(rel)
        except Exception:
            for rel in reversed(written_rels):
                st = global_pre_state[rel]
                try:
                    _atomic_write_file(
                        resolve_safe_path(main_ws, rel),
                        st["before_content"] if st["existed"] else None,
                    )
                except Exception:
                    pass
            raise

        # Record post-adopt canonical SHA-256 per written path so undo stays safe against later user edits
        for rel in written_rels:
            raw_after, _, _ = _safe_read_regular_bytes(main_ws, rel)
            txt_after, bin_after = _decode_utf8_if_text(raw_after)
            global_pre_state[rel]["after_sha256"] = _sha256_canonical(raw_after, txt_after, bin_after)

        after_tree = await capture_workspace_snapshot(main_ws)
        batch_snapshot_id = ""
        if before_tree and after_tree:
            snap = store.record_workspace_snapshot(
                session_id=session_id,
                run_id=str(handoffs[0]["run_id"]),
                step=0,
                trigger_tool="worker_handoff_batch_adopt",
                label=f"批量采纳 {len(ordered_ids)} 份 Worker 交接撤销快照",
                tree_sha=before_tree,
                after_tree=after_tree,
            )
            batch_snapshot_id = snap["id"]

        # 5. Update every handoff atomically (revert all disk writes + prior DB statuses on any error)
        updated_handoffs: list[dict[str, Any]] = []
        prior_statuses: list[tuple[str, str]] = []
        try:
            for h in handoffs:
                hid = str(h["id"])
                h_paths = per_handoff_paths[hid]
                h_undo_state = {p: dict(global_pre_state[p]) for p in h_paths if p in global_pre_state}
                prior_statuses.append((hid, str(h["status"])))
                upd = store.update_worker_handoff(
                    hid,
                    expected_statuses=("pending", "undone"),
                    status="adopted",
                    adopted_paths=h_paths,
                    adopted_hunks={},
                    undo_snapshot_id=batch_snapshot_id,
                    undo_state=h_undo_state,
                    worker_verification_stale=True,
                    acceptance_status="stale",
                    final_verification=[],
                    final_revision="",
                )
                updated_handoffs.append(upd)
        except Exception:
            for rel in reversed(written_rels):
                st = global_pre_state[rel]
                try:
                    _atomic_write_file(
                        resolve_safe_path(main_ws, rel),
                        st["before_content"] if st["existed"] else None,
                    )
                except Exception:
                    pass
            for prev_hid, prev_st in reversed(prior_statuses[:-1]):
                try:
                    store.update_worker_handoff(prev_hid, status=prev_st)
                except Exception:
                    pass
            raise

        prog = store.run_progress(session_id)
        if prog and prog.get("acceptance") == "verified":
            store.record_progress(
                session_id,
                prog["run_id"],
                prog["phase"],
                int(prog["step"]),
                tool=prog.get("tool", ""),
                acceptance="stale",
                revision="",
            )

    # 6. Execute configured Stop verification ONCE across the merged main workspace
    final_verification: list[dict[str, Any]] = []
    acceptance_status = "stale"
    final_revision = ""
    verification_runs = 0
    if run_verification and verifier is not None and sandbox is not None:
        checks = await verifier.run_stop_hooks(workspace_root=main_ws, sandbox=sandbox)
        if checks:
            verification_runs = 1
            final_verification = [c.to_dict() for c in checks]
            all_passed = all(c.passed for c in checks)
            acceptance_status = "verified" if all_passed else "failed"
            final_revision = (checks[0].revision or await workspace_revision(main_ws)) if all_passed else ""
            store.add_trace(
                session_id=session_id,
                run_id=str(handoffs[0]["run_id"]),
                step=0,
                kind="hook",
                name="worker_handoff_batch_reverify",
                status="ok" if all_passed else "blocked",
                latency_ms=sum(c.latency_ms for c in checks),
                metadata={
                    "handoff_ids": ordered_ids,
                    "hook_event": "Stop",
                    "results": final_verification,
                },
            )
            updated_handoffs = [
                store.update_worker_handoff(
                    hid,
                    acceptance_status=acceptance_status,
                    final_verification=final_verification,
                    final_revision=final_revision,
                )
                for hid in ordered_ids
            ]

    return {
        "handoff_ids": ordered_ids,
        "handoffs": updated_handoffs,
        "adopted_paths": sorted(written_rels),
        "batch_snapshot_id": batch_snapshot_id,
        "overlapping_paths": {},
        "worker_verification_stale": True,
        "acceptance_status": acceptance_status,
        "final_verification": final_verification,
        "final_revision": final_revision,
        "verification_runs": verification_runs,
    }
