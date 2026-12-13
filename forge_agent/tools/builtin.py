"""Minimal high-leverage built-in toolset: read, write, edit, grep, bash."""

from __future__ import annotations

import ast
import asyncio
import difflib
import fnmatch
import hashlib
import inspect
import re
import shutil
from pathlib import Path
from typing import Any

from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.diagnostics import run_diagnostics
from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.memory import append_memory_entry, resolve_global_memory_path
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.symbols import find_symbols
from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry
from forge_agent.tools.web_fetch import build_web_fetch_tool

IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".forge"}

_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _file_fingerprint(target: Path) -> tuple[int, str] | None:
    try:
        st = target.stat()
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        return (st.st_mtime_ns, digest)
    except OSError:
        return None


def _record_fingerprint(target: Path, ctx: ToolContext) -> None:
    fp = _file_fingerprint(target)
    if fp is not None:
        ctx.file_fingerprints[str(target.resolve())] = fp


def _check_stale_read(target: Path, rel_path: str, ctx: ToolContext) -> str | None:
    """Stale Read Guard: block edits if the file changed on disk since the agent last read it."""
    key = str(target.resolve())
    prev = ctx.file_fingerprints.get(key)
    if prev is None or not target.exists():
        return None
    curr = _file_fingerprint(target)
    if curr is not None and curr[1] != prev[1]:
        return (
            f"StaleReadError: '{rel_path}' was modified externally since you last read it "
            f"(sha256 changed from {prev[1][:8]} to {curr[1][:8]}). "
            f"Call read_file(path='{rel_path}') first to inspect the latest contents before editing."
        )
    return None


_MAX_TEXT_FILE_BYTES = 5 * 1024 * 1024  # 5 MB safety cap for text read/edit


def _check_binary_or_huge_file(target: Path, rel_path: str) -> str | None:
    """Reject binary files (NUL byte sniff) and oversized files before loading into LLM context."""
    try:
        size = target.stat().st_size
    except OSError as exc:
        return f"Error: cannot stat '{rel_path}': {exc}"
    if size > _MAX_TEXT_FILE_BYTES:
        mb = round(size / (1024 * 1024), 2)
        return (
            f"Error: '{rel_path}' is too large ({mb} MB > 5 MB limit) for direct text load. "
            "Use `grep_search` or targeted scripts to inspect specific slices."
        )
    try:
        with target.open("rb") as fh:
            sample = fh.read(8192)
    except OSError as exc:
        return f"Error: cannot read '{rel_path}': {exc}"
    if b"\x00" in sample:
        return (
            f"Error: '{rel_path}' appears to be a binary file ({size} bytes) and cannot be read/edited as UTF-8 text."
        )
    return None


async def _read_file(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(args.get("path", "")).strip()
    if not rel_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)

    start_line = max(1, int(args.get("start_line", 1)))
    end_line_raw = args.get("end_line")
    end_line = int(end_line_raw) if end_line_raw is not None else start_line + 249

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    if not target.exists():
        return ToolExecutionResult(output=f"Error: file '{rel_path}' does not exist.", is_error=True)
    if target.is_dir():
        entries = sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())
        return ToolExecutionResult(
            output=f"Directory listing for '{rel_path}':\n" + "\n".join(entries)
        )

    bin_err = _check_binary_or_huge_file(target, rel_path)
    if bin_err:
        return ToolExecutionResult(output=bin_err, is_error=True)

    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    _record_fingerprint(target, ctx)
    total_lines = len(lines)
    end_clamped = min(total_lines, max(start_line, end_line))
    selected = lines[start_line - 1 : end_clamped]
    numbered = [f"{idx:>4} | {line}" for idx, line in enumerate(selected, start=start_line)]
    header = f"File: {rel_path} (showing lines {start_line}-{end_clamped} of {total_lines})\n"
    footer = ""
    if end_clamped < total_lines:
        footer = f"\n... ({total_lines - end_clamped} more lines; call read_file with start_line={end_clamped + 1})"
    return ToolExecutionResult(
        output=header + "\n".join(numbered) + footer,
        metadata={"path": rel_path, "total_lines": total_lines},
    )


async def _write_file(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(args.get("path", "")).strip()
    content = str(args.get("content", ""))
    if not rel_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    stale_err = _check_stale_read(target, rel_path, ctx)
    if stale_err:
        return ToolExecutionResult(output=stale_err, is_error=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _record_fingerprint(target, ctx)
    line_count = len(content.splitlines())
    return ToolExecutionResult(
        output=f"Wrote {len(content)} chars ({line_count} lines) to '{rel_path}'.",
        metadata={"path": rel_path, "chars": len(content), "lines": line_count},
    )


def _locate_fuzzy_block(original: str, old_text: str) -> tuple[int, int, str] | None:
    """Fallback matcher for CRLF/LF differences or trailing-whitespace mismatches.

    Returns (start_char_idx, end_char_idx, match_mode) ONLY when a strictly unique match exists.
    """
    # 1. Line-ending normalized exact match
    orig_lf = original.replace("\r\n", "\n")
    old_lf = old_text.replace("\r\n", "\n")
    if orig_lf != original or old_lf != old_text:
        if orig_lf.count(old_lf) == 1:
            return (-1, -1, "line_ending_normalized")

    # 2. Line-by-line right-whitespace-trimmed unique block match
    orig_lines = original.splitlines(keepends=True)
    old_lines = old_lf.splitlines()
    if not old_lines or len(old_lines) > len(orig_lines):
        return None

    old_norm = [ln.rstrip() for ln in old_lines]
    orig_norm = [ln.rstrip("\r\n").rstrip() for ln in orig_lines]
    matched_starts: list[int] = []
    window = len(old_norm)
    for i in range(len(orig_norm) - window + 1):
        if orig_norm[i : i + window] == old_norm:
            matched_starts.append(i)
            if len(matched_starts) > 1:
                return None

    if len(matched_starts) != 1:
        return None

    start_line_idx = matched_starts[0]
    start_char = sum(len(ln) for ln in orig_lines[:start_line_idx])
    end_char = sum(len(ln) for ln in orig_lines[: start_line_idx + window])
    # Preserve trailing newline of the last matched line if old_text did not end with one
    if not old_text.endswith(("\n", "\r\n")) and orig_lines[start_line_idx + window - 1].endswith("\n"):
        if orig_lines[start_line_idx + window - 1].endswith("\r\n"):
            end_char -= 2
        else:
            end_char -= 1
    return (start_char, end_char, "whitespace_normalized")


def _check_python_syntax(rel_path: str, source: str) -> tuple[bool, str]:
    """Run zero-cost ast.parse validation on Python files immediately after edits."""
    if not rel_path.lower().endswith(".py"):
        return True, ""
    try:
        ast.parse(source, filename=rel_path)
        return True, "[syntax: OK]"
    except SyntaxError as exc:
        return False, f"[syntax warning: SyntaxError at line {exc.lineno}: {exc.msg}]"


async def _edit_file(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(args.get("path", "")).strip()
    old_text = str(args.get("old_text", ""))
    new_text = str(args.get("new_text", ""))
    if not rel_path or not old_text:
        return ToolExecutionResult(
            output="Error: 'path' and non-empty 'old_text' are required.", is_error=True
        )

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    if not target.exists() or target.is_dir():
        return ToolExecutionResult(output=f"Error: file '{rel_path}' not found.", is_error=True)
    bin_err = _check_binary_or_huge_file(target, rel_path)
    if bin_err:
        return ToolExecutionResult(output=bin_err, is_error=True)
    stale_err = _check_stale_read(target, rel_path, ctx)
    if stale_err:
        return ToolExecutionResult(output=stale_err, is_error=True)

    original = target.read_text(encoding="utf-8")
    occurrences = original.count(old_text)
    match_mode = "exact"

    if occurrences == 1:
        updated = original.replace(old_text, new_text, 1)
    elif occurrences > 1:
        return ToolExecutionResult(
            output=f"Error: 'old_text' matched {occurrences} places in '{rel_path}'. Provide more surrounding context.",
            is_error=True,
        )
    else:
        fuzzy = _locate_fuzzy_block(original, old_text)
        if fuzzy is None:
            return ToolExecutionResult(
                output=f"Error: 'old_text' not found in '{rel_path}'. Read the file first to verify exact text.",
                is_error=True,
            )
        start_idx, end_idx, match_mode = fuzzy
        if match_mode == "line_ending_normalized":
            eol = "\r\n" if "\r\n" in original else "\n"
            orig_lf = original.replace("\r\n", "\n")
            old_lf = old_text.replace("\r\n", "\n")
            new_lf = new_text.replace("\r\n", "\n")
            updated = orig_lf.replace(old_lf, new_lf, 1).replace("\n", eol)
        else:
            eol = "\r\n" if "\r\n" in original else "\n"
            repl = new_text.replace("\r\n", "\n").replace("\n", eol)
            updated = original[:start_idx] + repl + original[end_idx:]

    target.write_text(updated, encoding="utf-8")
    _record_fingerprint(target, ctx)

    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=2,
        )
    )
    diff_text = "".join(diff_lines)
    syntax_ok, syntax_note = _check_python_syntax(rel_path, updated)
    note_suffix = f" {syntax_note}" if syntax_note else ""
    mode_note = f" (match={match_mode})" if match_mode != "exact" else ""
    return ToolExecutionResult(
        output=f"Edited '{rel_path}' successfully{mode_note}.{note_suffix}\n```diff\n{diff_text}```",
        metadata={
            "path": rel_path,
            "diff": diff_text,
            "match_mode": match_mode,
            "syntax_ok": syntax_ok,
        },
    )


async def _multi_edit(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Apply multiple atomic search-and-replace hunks to one file in a single tool turn."""
    rel_path = str(args.get("path", "")).strip()
    edits = args.get("edits")
    if not rel_path or not isinstance(edits, list) or not edits:
        return ToolExecutionResult(
            output="Error: 'path' and non-empty 'edits' array are required.", is_error=True
        )

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    if not target.exists() or target.is_dir():
        return ToolExecutionResult(output=f"Error: file '{rel_path}' not found.", is_error=True)
    bin_err = _check_binary_or_huge_file(target, rel_path)
    if bin_err:
        return ToolExecutionResult(output=bin_err, is_error=True)
    stale_err = _check_stale_read(target, rel_path, ctx)
    if stale_err:
        return ToolExecutionResult(output=stale_err, is_error=True)

    original = target.read_text(encoding="utf-8")
    working = original
    modes: list[str] = []

    for idx, item in enumerate(edits, start=1):
        if not isinstance(item, dict):
            return ToolExecutionResult(
                output=f"Error: edit #{idx} must be an object with 'old_text' and 'new_text'.",
                is_error=True,
            )
        old_text = str(item.get("old_text", ""))
        new_text = str(item.get("new_text", ""))
        if not old_text:
            return ToolExecutionResult(
                output=f"Error: edit #{idx} has empty 'old_text'. No changes were written.",
                is_error=True,
            )
        occurrences = working.count(old_text)
        if occurrences == 1:
            working = working.replace(old_text, new_text, 1)
            modes.append("exact")
        elif occurrences > 1:
            return ToolExecutionResult(
                output=(
                    f"Error: edit #{idx} 'old_text' matched {occurrences} places in '{rel_path}'. "
                    "Aborted atomically — no changes were written."
                ),
                is_error=True,
            )
        else:
            fuzzy = _locate_fuzzy_block(working, old_text)
            if fuzzy is None:
                return ToolExecutionResult(
                    output=(
                        f"Error: edit #{idx} 'old_text' not found in '{rel_path}'. "
                        "Aborted atomically — no changes were written."
                    ),
                    is_error=True,
                )
            start_idx, end_idx, mode = fuzzy
            eol = "\r\n" if "\r\n" in working else "\n"
            if mode == "line_ending_normalized":
                working = (
                    working.replace("\r\n", "\n")
                    .replace(old_text.replace("\r\n", "\n"), new_text.replace("\r\n", "\n"), 1)
                    .replace("\n", eol)
                )
            else:
                repl = new_text.replace("\r\n", "\n").replace("\n", eol)
                working = working[:start_idx] + repl + working[end_idx:]
            modes.append(mode)

    target.write_text(working, encoding="utf-8")
    _record_fingerprint(target, ctx)
    diff_lines = list(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            working.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=2,
        )
    )
    diff_text = "".join(diff_lines)
    syntax_ok, syntax_note = _check_python_syntax(rel_path, working)
    note_suffix = f" {syntax_note}" if syntax_note else ""
    return ToolExecutionResult(
        output=f"Applied {len(edits)} atomic edits to '{rel_path}'.{note_suffix}\n```diff\n{diff_text}```",
        metadata={
            "path": rel_path,
            "diff": diff_text,
            "edits_count": len(edits),
            "match_modes": modes,
            "syntax_ok": syntax_ok,
        },
    )


def _clean_diff_path(raw: str) -> str:
    cleaned = raw.strip().split("\t", 1)[0].strip()
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    return cleaned


def _parse_unified_diff(patch_text: str) -> list[dict[str, Any]]:
    """Parse standard multi-file Unified Diff into structured file patches and hunks."""
    lines = patch_text.replace("\r\n", "\n").splitlines()
    files: list[dict[str, Any]] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if line.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            old_path = _clean_diff_path(line[4:])
            new_path = _clean_diff_path(lines[i + 1][4:])
            i += 2
            hunks: list[dict[str, Any]] = []
            while i < n:
                if lines[i].startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
                    break
                if lines[i].startswith("diff --git "):
                    break
                m = _HUNK_HEADER_RE.match(lines[i])
                if m:
                    old_start = int(m.group(1))
                    old_count = int(m.group(2)) if m.group(2) is not None else 1
                    new_start = int(m.group(3))
                    new_count = int(m.group(4)) if m.group(4) is not None else 1
                    i += 1
                    hunk_lines: list[str] = []
                    while i < n:
                        hl = lines[i]
                        if (
                            hl.startswith("@@ ")
                            or hl.startswith("diff --git ")
                            or (hl.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "))
                        ):
                            break
                        if hl.startswith("\\ No newline at end of file"):
                            i += 1
                            continue
                        if hl.startswith((" ", "+", "-")):
                            hunk_lines.append(hl)
                        elif hl == "":
                            hunk_lines.append(" ")
                        else:
                            break
                        i += 1
                    hunks.append(
                        {
                            "old_start": old_start,
                            "old_count": old_count,
                            "new_start": new_start,
                            "new_count": new_count,
                            "lines": hunk_lines,
                        }
                    )
                    continue
                i += 1
            files.append({"old_path": old_path, "new_path": new_path, "hunks": hunks})
            continue
        i += 1
    return files


def _apply_hunks_to_text(original: str, hunks: list[dict[str, Any]], rel_path: str) -> str:
    """Apply parsed unified diff hunks to text with small line-offset tolerance."""
    had_trailing_nl = original.endswith("\n") or original == ""
    eol = "\r\n" if "\r\n" in original else "\n"
    src_lines = original.replace("\r\n", "\n").splitlines()
    offset = 0

    for idx, hunk in enumerate(hunks, start=1):
        old_block = [hl[1:] for hl in hunk["lines"] if hl[0] in (" ", "-")]
        new_block = [hl[1:] for hl in hunk["lines"] if hl[0] in (" ", "+")]
        expected = max(0, hunk["old_start"] - 1 + offset)
        block_len = len(old_block)

        match_pos: int | None = None
        if block_len == 0:
            match_pos = min(expected, len(src_lines))
        else:
            # Exact at expected offset, then scan nearby (+/- 25 lines), then unique global fallback
            candidates = [expected] + [
                pos
                for delta in range(1, 26)
                for pos in (expected - delta, expected + delta)
                if 0 <= pos <= len(src_lines) - block_len
            ]
            for pos in candidates:
                if 0 <= pos <= len(src_lines) - block_len and src_lines[pos : pos + block_len] == old_block:
                    match_pos = pos
                    break
            if match_pos is None:
                all_hits = [
                    pos
                    for pos in range(len(src_lines) - block_len + 1)
                    if src_lines[pos : pos + block_len] == old_block
                ]
                if len(all_hits) == 1:
                    match_pos = all_hits[0]

        if match_pos is None:
            raise ValueError(
                f"Hunk #{idx} could not be matched cleanly in '{rel_path}' near line {hunk['old_start']}."
            )
        src_lines[match_pos : match_pos + block_len] = new_block
        offset += len(new_block) - block_len

    result = eol.join(src_lines)
    if had_trailing_nl and src_lines:
        result += eol
    return result


async def _apply_patch(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Atomically apply a multi-file Unified Diff patch with Stale Read Guard protection."""
    patch_text = str(args.get("patch", "")).strip()
    if not patch_text:
        return ToolExecutionResult(output="Error: 'patch' unified diff text is required.", is_error=True)

    parsed = _parse_unified_diff(patch_text)
    if not parsed:
        return ToolExecutionResult(
            output="Error: no valid unified diff headers (`--- a/...` / `+++ b/...` + `@@ ... @@`) found in patch.",
            is_error=True,
        )

    staged: list[tuple[str, Path, str, str]] = []  # (rel_path, target, original, updated)
    for fpatch in parsed:
        old_p = fpatch["old_path"]
        new_p = fpatch["new_path"]
        is_create = old_p in {"/dev/null", "dev/null"}
        is_delete = new_p in {"/dev/null", "dev/null"}
        if is_delete:
            return ToolExecutionResult(
                output=f"Error: file deletion via apply_patch is not supported ('{old_p}'). Aborted atomically.",
                is_error=True,
            )
        rel_path = new_p or old_p
        target = resolve_safe_path(ctx.workspace_root, rel_path)
        if not is_create:
            if not target.exists() or target.is_dir():
                return ToolExecutionResult(
                    output=f"Error: file '{rel_path}' not found. Aborted atomically.",
                    is_error=True,
                )
            stale_err = _check_stale_read(target, rel_path, ctx)
            if stale_err:
                return ToolExecutionResult(output=stale_err, is_error=True)
            original = target.read_text(encoding="utf-8")
        else:
            original = ""

        try:
            updated = _apply_hunks_to_text(original, fpatch["hunks"], rel_path)
        except ValueError as exc:
            return ToolExecutionResult(
                output=f"Error: {exc} Aborted atomically — no files were modified.",
                is_error=True,
            )
        staged.append((rel_path, target, original, updated))

    # Commit all staged files atomically after all hunks validated
    diffs: list[str] = []
    touched: list[str] = []
    for rel_path, target, original, updated in staged:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(updated, encoding="utf-8")
        _record_fingerprint(target, ctx)
        touched.append(rel_path)
        d = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                n=2,
            )
        )
        if d:
            diffs.append(d)

    return ToolExecutionResult(
        output=f"Applied patch atomically across {len(touched)} file(s): {', '.join(touched)}.\n```diff\n{''.join(diffs)}```",
        metadata={"paths": touched, "path": touched[0] if touched else "", "files_count": len(touched)},
    )


async def _rg_grep(
    rg_bin: str,
    pattern: str,
    base: Path,
    workspace_root: Path,
    max_results: int,
) -> list[str] | None:
    """Fast native ripgrep search honoring .gitignore & .forgeignore; returns None on failure to trigger Python fallback."""
    ws = workspace_root.resolve()
    args = [
        rg_bin,
        "--line-number",
        "--no-heading",
        "--color=never",
        "--no-require-git",
        "--max-count",
        str(max_results),
        "--glob",
        "!.git",
        "--glob",
        "!.forge/**",
        "--glob",
        "!.venv/**",
        "--glob",
        "!node_modules/**",
    ]
    gitignore = ws / ".gitignore"
    if gitignore.is_file():
        args.extend(["--ignore-file", str(gitignore)])
    forgeignore = ws / ".forgeignore"
    if forgeignore.is_file():
        args.extend(["--ignore-file", str(forgeignore)])
    args.extend(["--", pattern, str(base)])
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(ws),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=10.0)
    except (OSError, asyncio.TimeoutError):
        return None
    # rg exit codes: 0 = matches found, 1 = no matches, 2 = error (e.g. invalid regex)
    if proc.returncode not in (0, 1):
        return None
    if proc.returncode == 1:
        return []

    matches: list[str] = []
    for raw_line in stdout_b.decode("utf-8", errors="replace").splitlines():
        if not raw_line:
            continue
        if base.is_file():
            # Single-file rg output omits filename: `lineno:text`
            rel = base.resolve().relative_to(ws).as_posix()
            parts = raw_line.split(":", 1)
            if len(parts) == 2:
                matches.append(f"{rel}:{parts[0]}: {parts[1].strip()}")
        else:
            # Multi-file rg output: `path:lineno:text` (handle Windows drive prefix `C:\...`)
            m = re.match(r"^(?P<fp>(?:[A-Za-z]:)?[^:]+):(?P<ln>\d+):(?P<txt>.*)$", raw_line)
            if not m:
                continue
            fp = Path(m.group("fp"))
            try:
                rel = (fp if fp.is_absolute() else (ws / fp)).resolve().relative_to(ws).as_posix()
            except Exception:
                rel = m.group("fp").replace("\\", "/")
            matches.append(f"{rel}:{m.group('ln')}: {m.group('txt').strip()}")
        if len(matches) >= max_results:
            break
    return matches


async def _grep_search(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    pattern = str(args.get("pattern", "")).strip()
    subpath = str(args.get("path", ".")).strip() or "."
    max_results = min(100, max(1, int(args.get("max_results", 40))))
    if not pattern:
        return ToolExecutionResult(output="Error: 'pattern' is required.", is_error=True)

    base = resolve_safe_path(ctx.workspace_root, subpath)

    # Prefer native ripgrep (`rg`) when installed for multi-threaded C/Rust speed, with seamless Python fallback
    rg_bin = shutil.which("rg")
    if rg_bin:
        rg_hits = await _rg_grep(rg_bin, pattern, base, ctx.workspace_root, max_results)
        if rg_hits is not None:
            if not rg_hits:
                return ToolExecutionResult(
                    output=f"No matches found for '{pattern}' under '{subpath}'.",
                    metadata={"match_count": 0, "engine": "ripgrep"},
                )
            return ToolExecutionResult(
                output="\n".join(rg_hits),
                metadata={"match_count": len(rg_hits), "engine": "ripgrep"},
            )

    try:
        regex = re.compile(pattern)
    except re.error:
        regex = re.compile(re.escape(pattern))

    matches: list[str] = []
    files: list[Path]
    if base.is_file():
        files = [base]
    else:
        files = [p for _, p in iter_workspace_files(ctx.workspace_root, base=base)]

    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = file_path.relative_to(ctx.workspace_root.resolve()).as_posix()
        for lineno, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                matches.append(f"{rel}:{lineno}: {line.strip()}")
                if len(matches) >= max_results:
                    break
        if len(matches) >= max_results:
            break

    if not matches:
        return ToolExecutionResult(
            output=f"No matches found for '{pattern}' under '{subpath}'.",
            metadata={"match_count": 0, "engine": "python"},
        )
    return ToolExecutionResult(
        output="\n".join(matches),
        metadata={"match_count": len(matches), "engine": "python"},
    )


async def _glob_files(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Fast cross-platform workspace glob file finder (ignores .git/.venv/node_modules)."""
    pattern = str(args.get("pattern", "**/*")).strip() or "**/*"
    subpath = str(args.get("path", ".")).strip() or "."
    max_results = min(200, max(1, int(args.get("max_results", 80))))

    base = resolve_safe_path(ctx.workspace_root, subpath)
    if not base.exists():
        return ToolExecutionResult(output=f"Error: path '{subpath}' does not exist.", is_error=True)

    root = ctx.workspace_root.resolve()
    matches: list[str] = []
    # Normalize simple filename globs like "*.py" to match recursively under base
    match_full = "/" in pattern or "\\" in pattern or "**" in pattern
    norm_pat = pattern.replace("\\", "/")

    for rel_str, p in iter_workspace_files(root, base=base):
        rel_from_base = p.relative_to(base.resolve()).as_posix()
        matched = (
            p.match(norm_pat) or fnmatch.fnmatchcase(rel_from_base, norm_pat)
            if match_full
            else fnmatch.fnmatchcase(p.name, norm_pat)
        )
        if matched:
            matches.append(rel_str)
            if len(matches) >= max_results:
                break

    if not matches:
        return ToolExecutionResult(
            output=f"No files matched pattern '{pattern}' under '{subpath}'.",
            metadata={"match_count": 0},
        )
    suffix = f"\n... (capped at {max_results} results)" if len(matches) >= max_results else ""
    return ToolExecutionResult(
        output="\n".join(matches) + suffix,
        metadata={"match_count": len(matches), "pattern": pattern},
    )


async def _run_bash(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    command = str(args.get("command", "")).strip()
    timeout = min(120, max(1, int(args.get("timeout", 30))))
    background = bool(args.get("background", False))
    if not command:
        return ToolExecutionResult(output="Error: 'command' is required.", is_error=True)

    if background:
        if ctx.sandbox.mode != "local":
            return ToolExecutionResult(
                output="Error: background processes are currently supported only in 'local' sandbox mode.",
                is_error=True,
            )
        mp = await get_process_manager().start(
            command=command,
            cwd=ctx.workspace_root,
            run_id=ctx.run_id,
        )
        _, initial = get_process_manager().read_output(mp.id, tail_lines=30)
        summary = mp.status_summary()
        out = (
            f"[background started] process_id={mp.id} pid={mp.proc.pid} "
            f"running={mp.running} exit_code={mp.proc.returncode}"
        )
        if initial.strip():
            out += f"\n--- INITIAL OUTPUT ---\n{initial}"
        return ToolExecutionResult(output=out, metadata=summary)

    on_output = None
    if ctx.emit_event is not None:
        async def _emit_chunk(chunk: str) -> None:
            if ctx.emit_event is not None:
                await ctx.emit_event(
                    AgentEvent(
                        type=EventType.TOOL_OUTPUT_DELTA,
                        session_id=ctx.session_id,
                        run_id=ctx.run_id,
                        step=ctx.step,
                        payload={
                            "tool_call_id": ctx.tool_call_id,
                            "name": "run_bash",
                            "delta": chunk,
                        },
                    )
                )

        on_output = _emit_chunk

    sig = inspect.signature(ctx.sandbox.run_command)
    if on_output is not None and "on_output" in sig.parameters:
        res = await ctx.sandbox.run_command(command, timeout=timeout, on_output=on_output)
    else:
        res = await ctx.sandbox.run_command(command, timeout=timeout)
    parts = [f"[sandbox={ctx.sandbox.mode}] exit_code={res.exit_code} duration={res.duration_ms}ms"]
    if res.stdout.strip():
        parts.append(f"--- STDOUT ---\n{res.stdout.rstrip()}")
    if res.stderr.strip():
        parts.append(f"--- STDERR ---\n{res.stderr.rstrip()}")
    return ToolExecutionResult(
        output="\n".join(parts),
        is_error=res.exit_code != 0 or res.timed_out,
        metadata={
            "exit_code": res.exit_code,
            "timed_out": res.timed_out,
            "duration_ms": res.duration_ms,
            "sandbox_mode": ctx.sandbox.mode,
        },
    )


async def _process_output(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    pid = str(args.get("process_id", "")).strip()
    tail_lines = min(200, max(1, int(args.get("tail_lines", 60))))
    if not pid:
        return ToolExecutionResult(output="Error: 'process_id' is required.", is_error=True)
    mp, text = get_process_manager().read_output(pid, tail_lines=tail_lines)
    if mp is None:
        return ToolExecutionResult(output=f"Error: background process '{pid}' not found.", is_error=True)
    header = (
        f"[process={mp.id}] running={mp.running} exit_code={mp.proc.returncode} "
        f"uptime={mp.status_summary()['uptime_sec']}s"
    )
    body = text.strip() or "(no output yet)"
    return ToolExecutionResult(output=f"{header}\n{body}", metadata=mp.status_summary())


async def _process_kill(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    pid = str(args.get("process_id", "")).strip()
    if not pid:
        return ToolExecutionResult(output="Error: 'process_id' is required.", is_error=True)
    ok = await get_process_manager().kill(pid)
    if not ok:
        return ToolExecutionResult(output=f"Error: background process '{pid}' not found.", is_error=True)
    return ToolExecutionResult(output=f"Terminated background process '{pid}'.", metadata={"process_id": pid})


async def _repo_map(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    query = str(args.get("query", "")).strip()
    max_files = min(40, max(1, int(args.get("max_files", 20))))
    max_chars = min(6000, max(400, int(args.get("max_chars", 2800))))
    res = build_repo_map(ctx.workspace_root, query=query, max_files=max_files, max_chars=max_chars)
    if not res.text:
        return ToolExecutionResult(
            output="No code symbols indexed in this workspace.",
            metadata={"files_indexed": res.files_indexed, "symbols_count": 0},
        )
    header = (
        f"[AST Repo Map] files_shown={res.files_shown}/{res.files_indexed} "
        f"symbols={res.symbols_count}"
        + (f" query='{query}'" if query else "")
    )
    return ToolExecutionResult(
        output=f"{header}\n{res.text}",
        metadata={
            "files_indexed": res.files_indexed,
            "files_shown": res.files_shown,
            "symbols_count": res.symbols_count,
            "truncated": res.truncated,
        },
    )


def build_todo_write_tool(store: Any) -> Tool:
    """Build a session-scoped persistent task checklist tool (Claude Code / Goose TodoWrite pattern)."""

    async def _todo_write(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        raw_todos = args.get("todos")
        if not isinstance(raw_todos, list):
            return ToolExecutionResult(
                output="Error: 'todos' must be an array of {id, content, status} items.",
                is_error=True,
            )
        saved = store.set_todos(ctx.session_id, raw_todos)
        if ctx.emit_event is not None:
            await ctx.emit_event(
                AgentEvent(
                    type=EventType.TODO_UPDATED,
                    session_id=ctx.session_id,
                    run_id=ctx.run_id,
                    step=ctx.step,
                    payload={"todos": saved},
                )
            )
        done = sum(1 for t in saved if t["status"] == "completed")
        lines = [f"Task checklist updated ({done}/{len(saved)} completed):"]
        icon = {"pending": "[ ]", "in_progress": "[~]", "completed": "[x]"}
        for t in saved:
            lines.append(f"  {icon.get(t['status'], '[ ]')} {t['content']}")
        return ToolExecutionResult(
            output="\n".join(lines),
            metadata={"total": len(saved), "completed": done, "todos": saved},
        )

    return Tool(
        name="todo_write",
        description=(
            "Create or update the structured task checklist for this session to track multi-step work "
            "(persisted across turns and context compactions)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "todos": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "description": "Short unique task id."},
                            "content": {"type": "string", "description": "Concise task description."},
                            "status": {
                                "type": "string",
                                "enum": ["pending", "in_progress", "completed"],
                                "description": "Current task status.",
                            },
                        },
                        "required": ["content", "status"],
                    },
                    "description": "Full updated checklist of tasks.",
                }
            },
            "required": ["todos"],
        },
        handler=_todo_write,
        read_only=True,
    )


async def _lsp_diagnostics(arguments: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(arguments.get("path") or "").strip() or None
    report = await run_diagnostics(ctx.workspace_root, rel_path=rel_path, timeout=10.0)
    return ToolExecutionResult(
        output=report.format_text(),
        is_error=False,
        metadata={
            "target": report.target,
            "providers": report.providers_used,
            "error_count": report.error_count,
            "warning_count": report.warning_count,
            "latency_ms": report.latency_ms,
        },
    )


async def _memory_write(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    scope = str(args.get("scope", "project")).strip().lower()
    section = str(args.get("section", "Learned Notes")).strip() or "Learned Notes"
    content = str(args.get("content", "")).strip()
    if scope not in {"project", "global"}:
        return ToolExecutionResult(output="Error: 'scope' must be 'project' or 'global'.", is_error=True)
    target = (
        resolve_global_memory_path()
        if scope == "global"
        else resolve_safe_path(ctx.workspace_root, "FORGE.md")
    )
    ok, msg = append_memory_entry(target, content=content, section=section)
    return ToolExecutionResult(
        output=msg,
        is_error=not ok,
        metadata={"scope": scope, "section": section, "path": str(target)},
    )


async def _code_symbols(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    symbol = str(args.get("symbol") or "").strip()
    action = str(args.get("action") or "definition").strip().lower()
    subpath = str(args.get("path") or ".").strip() or "."
    if not symbol:
        return ToolExecutionResult(output="Error: 'symbol' name is required.", is_error=True)
    if action not in {"definition", "references"}:
        return ToolExecutionResult(output="Error: 'action' must be 'definition' or 'references'.", is_error=True)
    hits = find_symbols(ctx.workspace_root, symbol, action=action, subpath=subpath, max_results=40)
    if not hits:
        return ToolExecutionResult(
            output=f"No {action} hits found for symbol '{symbol}' under '{subpath}'.",
            metadata={"symbol": symbol, "action": action, "hit_count": 0},
        )
    header = f"Found {len(hits)} {action} hit(s) for '{symbol}':"
    return ToolExecutionResult(
        output="\n".join([header] + [f"- {h.format_line()}" for h in hits]),
        metadata={"symbol": symbol, "action": action, "hit_count": len(hits)},
    )


_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@:{}-]{1,120}$")


async def _git_inspect(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Shell-free, read-only Git inspection tool safe for Plan/Ask/Debug/Code modes."""
    action = str(args.get("action", "status")).strip().lower()
    if action not in {"status", "diff", "log", "show", "branch"}:
        return ToolExecutionResult(
            output=f"Error: unsupported action '{action}'. Use one of: status, diff, log, show, branch.",
            is_error=True,
        )

    ref = str(args.get("ref", "")).strip()
    if ref:
        if ref.startswith("-") or not _SAFE_GIT_REF_RE.match(ref):
            return ToolExecutionResult(
                output=f"Error: invalid or unsafe git ref '{ref}' (must not start with '-').",
                is_error=True,
            )

    rel_path = str(args.get("path", "")).strip()
    safe_rel = ""
    if rel_path and rel_path != ".":
        try:
            target = resolve_safe_path(ctx.workspace_root, rel_path)
            safe_rel = str(target.relative_to(ctx.workspace_root.resolve())).replace("\\", "/")
        except (PermissionError, ValueError) as exc:
            return ToolExecutionResult(output=f"Error: invalid path '{rel_path}': {exc}", is_error=True)

    staged = bool(args.get("staged", False))
    max_count = max(1, min(50, int(args.get("max_count", 15))))

    cmd: list[str] = ["git", "-C", str(ctx.workspace_root)]
    if action == "status":
        cmd.extend(["status", "--short", "--branch"])
        if safe_rel:
            cmd.extend(["--", safe_rel])
    elif action == "diff":
        cmd.append("diff")
        if staged:
            cmd.append("--cached")
        if ref:
            cmd.append(ref)
        if safe_rel:
            cmd.extend(["--", safe_rel])
    elif action == "log":
        cmd.extend(["log", f"-n{max_count}", "--oneline", "--decorate"])
        if ref:
            cmd.append(ref)
        if safe_rel:
            cmd.extend(["--", safe_rel])
    elif action == "show":
        cmd.extend(["show", "--stat", ref or "HEAD"])
        if safe_rel:
            cmd.extend(["--", safe_rel])
    elif action == "branch":
        cmd.extend(["branch", "--list", "--verbose"])

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=15.0)
    except FileNotFoundError:
        return ToolExecutionResult(output="Error: `git` CLI is not installed on this host.", is_error=True)
    except asyncio.TimeoutError:
        if proc is not None:
            try:
                proc.kill()
                await proc.communicate()
            except ProcessLookupError:
                pass
        return ToolExecutionResult(output=f"Error: git {action} timed out after 15s.", is_error=True)
    finally:
        if proc is not None:
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    stdout_s = stdout_b.decode("utf-8", errors="replace").strip()
    stderr_s = stderr_b.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        return ToolExecutionResult(
            output=f"git {action} failed (exit {proc.returncode}): {stderr_s or stdout_s}",
            is_error=True,
            metadata={"action": action, "exit_code": proc.returncode},
        )
    if not stdout_s:
        stdout_s = f"(no output for `git {action}`)"
    return ToolExecutionResult(
        output=stdout_s,
        metadata={"action": action, "ref": ref, "path": safe_rel},
    )


def build_default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(
        Tool(
            name="read_file",
            description="Read a file (with line numbers) or list a directory inside the workspace.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative path inside the workspace."},
                    "start_line": {"type": "integer", "description": "1-based start line (default 1)."},
                    "end_line": {"type": "integer", "description": "1-based inclusive end line."},
                },
                "required": ["path"],
            },
            handler=_read_file,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="write_file",
            description="Create or overwrite a file inside the workspace.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path."},
                    "content": {"type": "string", "description": "Full UTF-8 file content."},
                },
                "required": ["path", "content"],
            },
            handler=_write_file,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="edit_file",
            description="Apply an exact search-and-replace edit to an existing file and return a unified diff.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path."},
                    "old_text": {"type": "string", "description": "Exact unique snippet to replace."},
                    "new_text": {"type": "string", "description": "Replacement text."},
                },
                "required": ["path", "old_text", "new_text"],
            },
            handler=_edit_file,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="multi_edit",
            description="Atomically apply multiple search-and-replace edits to one file in a single turn (all-or-nothing) and return a unified diff.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path."},
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old_text": {"type": "string", "description": "Exact unique snippet to replace."},
                                "new_text": {"type": "string", "description": "Replacement text."},
                            },
                            "required": ["old_text", "new_text"],
                        },
                        "description": "Ordered list of atomic edits to apply.",
                    },
                },
                "required": ["path", "edits"],
            },
            handler=_multi_edit,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="grep_search",
            description="Search files in the workspace using regex or plain text.",
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Regex or text pattern."},
                    "path": {"type": "string", "description": "Optional directory or file path (default '.')."},
                    "max_results": {"type": "integer", "description": "Max matching lines (default 40)."},
                },
                "required": ["pattern"],
            },
            handler=_grep_search,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="repo_map",
            description=(
                "Generate a compact AST structural map (classes, methods, function signatures) "
                "of the workspace ranked by cross-file references and optional query focus."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Optional symbol/file keywords to zoom in on."},
                    "max_files": {"type": "integer", "description": "Max files to include (default 20)."},
                },
            },
            handler=_repo_map,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="glob_files",
            description=(
                "Find files in the workspace matching a glob pattern (e.g. '*.py', 'src/**/*.ts'), "
                "cross-platform and automatically skipping .git/.venv/node_modules."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Glob pattern such as '*.py' or 'tests/**/test_*.py'."},
                    "path": {"type": "string", "description": "Optional starting directory (default '.')."},
                    "max_results": {"type": "integer", "description": "Max files to return (default 80, max 200)."},
                },
                "required": ["pattern"],
            },
            handler=_glob_files,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="run_bash",
            description=(
                "Run a shell command inside the configured workspace sandbox (e.g. pytest, git diff). "
                "Set background=true to launch long-running dev servers or watchers and inspect via process_output."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to execute."},
                    "timeout": {"type": "integer", "description": "Timeout in seconds (default 30, max 120)."},
                    "background": {"type": "boolean", "description": "Run asynchronously in background (default false)."},
                },
                "required": ["command"],
            },
            handler=_run_bash,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="process_output",
            description="Read recent stdout/stderr lines and status of a background process started by run_bash(background=true).",
            parameters={
                "type": "object",
                "properties": {
                    "process_id": {"type": "string", "description": "Background process ID (e.g. bg_1234abcd)."},
                    "tail_lines": {"type": "integer", "description": "Number of recent lines to return (default 60)."},
                },
                "required": ["process_id"],
            },
            handler=_process_output,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="process_kill",
            description="Terminate a background process started earlier in this run via run_bash(background=true).",
            parameters={
                "type": "object",
                "properties": {
                    "process_id": {"type": "string", "description": "Background process ID to terminate."},
                },
                "required": ["process_id"],
            },
            handler=_process_kill,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="lsp_diagnostics",
            description=(
                "Run static/LSP diagnostics (built-in Python AST undefined-name/syntax analysis plus "
                "installed ruff/pyright/tsc) on a file or the entire workspace."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional relative file path to diagnose (omit or '.' for workspace).",
                    }
                },
            },
            handler=_lsp_diagnostics,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="apply_patch",
            description=(
                "Atomically apply a multi-file standard Unified Diff patch (`--- a/path`, `+++ b/path`, `@@ ... @@`). "
                "All hunks across all files are validated before any file is written."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "patch": {
                        "type": "string",
                        "description": "Standard unified diff text covering one or more workspace files.",
                    }
                },
                "required": ["patch"],
            },
            handler=_apply_patch,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="memory_write",
            description=(
                "Persist a concise, reusable engineering convention, frequent command, or project pitfall "
                "into project `FORGE.md` or global `~/.forge/FORGE.md` for future sessions."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "scope": {
                        "type": "string",
                        "enum": ["project", "global"],
                        "description": "'project' writes to workspace FORGE.md; 'global' writes to ~/.forge/FORGE.md.",
                    },
                    "section": {
                        "type": "string",
                        "description": "Markdown heading under which to append the note (default 'Learned Notes').",
                    },
                    "content": {
                        "type": "string",
                        "description": "Concise single-bullet takeaway to remember across sessions (no secrets).",
                    },
                },
                "required": ["content"],
            },
            handler=_memory_write,
            read_only=False,
        )
    )
    registry.register(
        Tool(
            name="code_symbols",
            description=(
                "AST-backed IDE symbol navigation: locate exact symbol definitions ('definition') "
                "or all semantic usages/imports ('references') across Python and JS/TS/Go/Rust files."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["definition", "references"],
                        "description": "'definition' for Go-to-Definition; 'references' for Find-All-References.",
                    },
                    "symbol": {
                        "type": "string",
                        "description": "Exact symbol name (function, class, method, or variable).",
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative directory or file scope (default '.').",
                    },
                },
                "required": ["symbol"],
            },
            handler=_code_symbols,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="git_inspect",
            description=(
                "Shell-free, read-only Git repository inspection (`status`, `diff`, `log`, `show`, `branch`). "
                "Safe in Plan/Ask/Debug/Code modes without invoking `run_bash`."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "diff", "log", "show", "branch"],
                        "description": "Read-only git operation to perform (default 'status').",
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative file or directory path filter.",
                    },
                    "ref": {
                        "type": "string",
                        "description": "Optional git commit SHA, branch, or range (e.g. 'HEAD~1', 'main..HEAD').",
                    },
                    "staged": {
                        "type": "boolean",
                        "description": "For action='diff', inspect staged index changes (`--cached`).",
                    },
                    "max_count": {
                        "type": "integer",
                        "description": "For action='log', number of commits to show (1..50, default 15).",
                    },
                },
            },
            handler=_git_inspect,
            read_only=True,
        )
    )
    registry.register(build_web_fetch_tool())
    return registry
