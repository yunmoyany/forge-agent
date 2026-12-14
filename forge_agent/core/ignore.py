"""Zero-dependency `.gitignore` + `.forgeignore` workspace ignore engine.

Prunes ignored directories in-place during `os.walk` so AST Repo Map, `glob_files`,
`grep_search`, frozen workspace context previews, and Web workspace browsing never
waste tokens or I/O traversing build artifacts, caches, or user-excluded folders.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".forge",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".tox",
        ".mypy_cache",
        ".ruff_cache",
        ".idea",
        ".vscode",
        "coverage",
        "htmlcov",
        "AppData",
        ".cache",
        ".cargo",
        ".rustup",
        ".npm",
        ".gradle",
        "Library",
    }
)


@dataclass(frozen=True, slots=True)
class _IgnoreRule:
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool
    has_slash: bool


def _parse_ignore_lines(lines: list[str]) -> list[_IgnoreRule]:
    rules: list[_IgnoreRule] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:].strip()
            if not line:
                continue
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if not line:
            continue
        # Normalize leading "./"
        if line.startswith("./"):
            line = line[2:]
            anchored = True
        has_slash = "/" in line
        rules.append(
            _IgnoreRule(
                pattern=line,
                negated=negated,
                dir_only=dir_only,
                anchored=anchored,
                has_slash=has_slash,
            )
        )
    return rules


def _match_rule(rule: _IgnoreRule, rel_posix: str, is_dir: bool) -> bool:
    if rule.dir_only and not is_dir:
        # Also ignore files nested inside an ignored directory
        parts = rel_posix.split("/")[:-1]
        for idx in range(len(parts)):
            sub = "/".join(parts[: idx + 1])
            if _match_rule(
                _IgnoreRule(
                    pattern=rule.pattern,
                    negated=rule.negated,
                    dir_only=False,
                    anchored=rule.anchored,
                    has_slash=rule.has_slash,
                ),
                sub,
                is_dir=True,
            ):
                return True
        return False

    pat = rule.pattern
    if rule.anchored or rule.has_slash:
        if fnmatch.fnmatchcase(rel_posix, pat):
            return True
        # Handle leading "**/" convenience (e.g. "**/foo.log" matching "foo.log")
        if pat.startswith("**/") and fnmatch.fnmatchcase(rel_posix, pat[3:]):
            return True
        return False

    # Basename / any-segment match
    name = rel_posix.rsplit("/", 1)[-1]
    if fnmatch.fnmatchcase(name, pat):
        return True
    # Match any parent directory segment if not dir_only
    parts = rel_posix.split("/")
    return any(fnmatch.fnmatchcase(seg, pat) for seg in parts[:-1])


class WorkspaceIgnore:
    """Evaluates default exclusions + `.gitignore` + `.forgeignore` for a workspace."""

    def __init__(self, workspace_root: Path, rules: list[_IgnoreRule] | None = None) -> None:
        self.workspace_root = workspace_root.resolve()
        self.rules: list[_IgnoreRule] = rules if rules is not None else self._load_rules()

    def _load_rules(self) -> list[_IgnoreRule]:
        collected: list[_IgnoreRule] = []
        for fname in (".gitignore", ".forgeignore"):
            fp = self.workspace_root / fname
            if fp.is_file():
                try:
                    text = fp.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                collected.extend(_parse_ignore_lines(text.splitlines()))
        return collected

    def is_ignored(self, rel_posix: str, *, is_dir: bool = False) -> bool:
        norm = rel_posix.replace("\\", "/").strip("/")
        if not norm:
            return False
        parts = norm.split("/")
        if any(part in DEFAULT_IGNORED_DIRS for part in parts):
            return True
        ignored = False
        for rule in self.rules:
            if _match_rule(rule, norm, is_dir=is_dir):
                ignored = not rule.negated
        return ignored


def iter_workspace_files(
    workspace_root: Path,
    base: Path | None = None,
    *,
    limit: int | None = None,
    ignore: WorkspaceIgnore | None = None,
) -> Iterator[tuple[str, Path]]:
    """Yield `(rel_posix_from_workspace_root, Path)` in deterministic sorted order,
    pruning ignored directories in-place so large excluded trees are never descended."""
    root = workspace_root.resolve()
    start = (base or root).resolve()
    if not start.exists():
        return
    matcher = ignore or WorkspaceIgnore(root)
    if start.is_file():
        try:
            rel = start.relative_to(root).as_posix()
        except ValueError:
            return
        if not matcher.is_ignored(rel, is_dir=False):
            yield rel, start
        return

    count = 0
    for dirpath, dirnames, filenames in os.walk(start):
        cur = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in DEFAULT_IGNORED_DIRS:
                continue
            d_path = cur / d
            if d_path.is_symlink():
                try:
                    d_path.resolve().relative_to(root)
                except (ValueError, OSError):
                    continue
            try:
                rel_d = d_path.relative_to(root).as_posix()
            except ValueError:
                continue
            if not matcher.is_ignored(rel_d, is_dir=True):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            f_path = cur / fn
            if f_path.is_symlink():
                try:
                    f_path.resolve().relative_to(root)
                except (ValueError, OSError):
                    continue
            try:
                rel_f = f_path.relative_to(root).as_posix()
            except ValueError:
                continue
            if matcher.is_ignored(rel_f, is_dir=False):
                continue
            yield rel_f, f_path
            count += 1
            if limit is not None and count >= limit:
                return
