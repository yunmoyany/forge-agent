"""Bounded content evidence shared by completion gates and session review."""

import asyncio
import hashlib
import os
from pathlib import Path

from forge_agent.core.ignore import WorkspaceIgnore


def _revision(root: Path) -> str:
    """Fail closed on unreadable files, links or a workspace beyond the scan budget."""
    def fail(exc: OSError) -> None:
        raise exc

    try:
        root = root.resolve(strict=True)
        if not root.is_dir():
            return ""
        ignore = WorkspaceIgnore(root)
        digest = hashlib.sha256()
        remaining = 128 * 1024 * 1024
        count = 0
        for directory, dirs, files in os.walk(root, onerror=fail):
            base = Path(directory)
            dirs.sort()
            for name in dirs[:] + sorted(files):
                path = base / name
                rel = path.relative_to(root).as_posix()
                is_dir = name in dirs
                if ignore.is_ignored(rel, is_dir=is_dir):
                    if is_dir:
                        dirs.remove(name)
                    continue
                count += 1
                if count > 20000 or path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                    return ""
                if is_dir or name.endswith((".db", ".db-shm", ".db-wal", ".db-journal")):
                    continue
                if not path.is_file() or path.stat().st_size > remaining:
                    return ""
                with path.open("rb") as stream:
                    content = hashlib.sha256()
                    while chunk := stream.read(65536):
                        remaining -= len(chunk)
                        if remaining < 0:
                            return ""
                        content.update(chunk)
                digest.update(os.fsencode(rel) + b"\0" + content.digest())
        return "sha256:" + digest.hexdigest()
    except (OSError, RuntimeError, ValueError):
        return ""


async def workspace_revision(root: Path) -> str:
    return await asyncio.to_thread(_revision, root)
