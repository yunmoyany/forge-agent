"""Minimal high-leverage built-in toolset: read, write, edit, grep, bash."""

from __future__ import annotations

import ast
import asyncio
import difflib
import fnmatch
import hashlib
import inspect
import json
import os
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.diagnostics import DiagnosticReport
from forge_agent.core.diagnostics import run_diagnostics, run_fast_file_diagnostics
from forge_agent.core.code_index import WorkspaceCodeIndex
from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.memory import append_memory_entry, resolve_global_memory_path
from forge_agent.core.redaction import redact_secrets, redact_text
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.rules import match_posix_glob
from forge_agent.core.symbols import (
    ast_fallback_hover,
    ast_fallback_locations,
    ast_fallback_rename_preview,
    find_callers,
    find_symbols,
    identifier_at_position,
    lsp_definition,
    lsp_hover,
    lsp_references,
    lsp_rename_preview,
    trace_symbol_impact,
)
from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.sandbox.local import build_scrubbed_env
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry
from forge_agent.tools.web_fetch import build_web_fetch_tool

IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".forge"}

_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _read_text_preserve_eol(target: Path) -> str:
    """Read UTF-8 text without OS newline translation (prevents Windows LF -> CRLF corruption)."""
    with target.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def _detect_dominant_eol(text: str) -> str:
    """Detect dominant line ending so a single stray CRLF never flips an entire LF file."""
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    return "\r\n" if (crlf > 0 and crlf >= lf) else "\n"


def _adapt_local_eol(original: str, match_start: int, match_end: int, new_text: str) -> str:
    """Normalize replacement line endings locally to match the replaced span (or file's dominant EOL)."""
    if "\n" not in new_text and "\r" not in new_text:
        return new_text
    matched = original[match_start:match_end]
    if "\r\n" in matched:
        local_eol = "\r\n"
    elif "\n" in matched:
        local_eol = "\n"
    else:
        local_eol = _detect_dominant_eol(original)
    return new_text.replace("\r\n", "\n").replace("\n", local_eol)


def _find_lf_spans(original: str, needle: str) -> list[tuple[int, int]]:
    """Find non-overlapping `(start, end)` char offsets in `original` matching `needle` modulo CRLF/LF."""
    lf_to_orig: list[int] = []
    orig_lf_chars: list[str] = []
    i = 0
    n = len(original)
    while i < n:
        if original[i] == "\r" and i + 1 < n and original[i + 1] == "\n":
            lf_to_orig.append(i)
            orig_lf_chars.append("\n")
            i += 2
        else:
            lf_to_orig.append(i)
            orig_lf_chars.append(original[i])
            i += 1
    lf_to_orig.append(n)
    orig_lf = "".join(orig_lf_chars)
    needle_lf = needle.replace("\r\n", "\n")
    if not needle_lf:
        return []
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = orig_lf.find(needle_lf, pos)
        if idx == -1:
            break
        end_idx = idx + len(needle_lf)
        spans.append((lf_to_orig[idx], lf_to_orig[end_idx]))
        pos = end_idx
    return spans


def _replace_spans_preserve_eol(original: str, spans: list[tuple[int, int]], new_text: str) -> str:
    """Splice locally-EOL-adapted `new_text` at exact `(start, end)` spans without touching other lines."""
    out: list[str] = []
    cursor = 0
    for s, e in spans:
        out.append(original[cursor:s])
        out.append(_adapt_local_eol(original, s, e, new_text))
        cursor = e
    out.append(original[cursor:])
    return "".join(out)


def _write_text_preserve_eol(target: Path, content: str) -> None:
    """Atomically write UTF-8 text preserving exact line endings via temp-file replace."""
    tmp = target.parent / f".{target.name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        with tmp.open("w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _check_resolved_secret_path(
    target: Path,
    rel_path: str,
    ctx: ToolContext | None = None,
) -> str | None:
    """Defense-in-depth: block symlinks, NTFS ADS, trailing-dot dirs, or canonical paths resolving to sensitive secret/control files."""
    from forge_agent.core.hooks import _path_resolves_in_dirs, matches_denied_secret_path

    deny_dirs = tuple(Path(p) for p in (getattr(ctx, "deny_data_dirs", ()) or ())) if ctx is not None else ()
    allow_container = bool(getattr(ctx, "allow_container_secrets", False)) if ctx is not None else False
    ws_root = getattr(ctx, "workspace_root", None) if ctx is not None else None

    if allow_container:
        if deny_dirs and (
            _path_resolves_in_dirs(str(target), deny_dirs, workspace_root=ws_root)
            or _path_resolves_in_dirs(rel_path, deny_dirs, workspace_root=ws_root)
        ):
            return f"Error: access to sensitive secret path '{rel_path}' is blocked."
        return None

    if matches_denied_secret_path(
        rel_path,
        resolved_path=target,
        extra_deny_dirs=deny_dirs,
        workspace_root=ws_root,
    ):
        return f"Error: access to sensitive secret path '{rel_path}' is blocked."
    return None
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


def _opt_int(
    args: dict[str, Any],
    key: str,
    default: int,
    lo: int | None = None,
    hi: int | None = None,
) -> int:
    """Safely parse an optional integer argument, tolerating JSON null, booleans, and numeric strings."""
    raw = args.get(key)
    if raw is None or isinstance(raw, bool):
        val = default
    else:
        try:
            if isinstance(raw, str):
                raw = raw.strip()
                val = int(raw) if raw else default
            else:
                val = int(raw)
        except (TypeError, ValueError, OverflowError):
            val = default
    if lo is not None and val < lo:
        val = lo
    if hi is not None and val > hi:
        val = hi
    return val


def _opt_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    """Safely parse an optional boolean argument, tolerating JSON null, numbers, and string booleans."""
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return bool(raw)
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in {"1", "true", "yes", "y", "on"}:
            return True
        if norm in {"0", "false", "no", "n", "off", ""}:
            return False
    return default


async def _read_file(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(args.get("path", "")).strip()
    if not rel_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)

    start_line = _opt_int(args, "start_line", 1, lo=1)
    end_line = _opt_int(args, "end_line", start_line + 499, lo=start_line)

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    sec_err = _check_resolved_secret_path(target, rel_path, ctx)
    if sec_err:
        return ToolExecutionResult(output=sec_err, is_error=True)
    if not target.exists():
        return ToolExecutionResult(output=f"Error: file '{rel_path}' does not exist.", is_error=True)
    if target.is_dir():
        all_entries = sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())
        shown = all_entries[:500]
        extra = f"\n... (+{len(all_entries) - 500} more entries; narrow with glob_files)" if len(all_entries) > 500 else ""
        return ToolExecutionResult(
            output=f"Directory listing for '{rel_path}' ({len(all_entries)} entries):\n" + "\n".join(shown) + extra
        )

    bin_err = _check_binary_or_huge_file(target, rel_path)
    if bin_err:
        return ToolExecutionResult(output=bin_err, is_error=True)

    raw_bytes = target.read_bytes()
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    try:
        ctx.file_fingerprints[str(target.resolve())] = (
            target.stat().st_mtime_ns,
            hashlib.sha256(raw_bytes).hexdigest(),
        )
    except OSError:
        pass
    total_lines = len(lines)
    if total_lines == 0:
        return ToolExecutionResult(
            output=f"File: {rel_path} (empty file, 0 lines)",
            metadata={"path": rel_path, "total_lines": 0},
        )
    if start_line > total_lines:
        return ToolExecutionResult(
            output=f"File: {rel_path} has only {total_lines} lines (requested start_line={start_line}).",
            metadata={"path": rel_path, "total_lines": total_lines},
        )
    end_clamped = min(total_lines, max(start_line, end_line))
    selected = lines[start_line - 1 : end_clamped]
    max_line_chars = 4000
    max_rendered_chars = 100_000
    numbered = []
    rendered_chars = 0
    actual_end = start_line - 1
    for idx, line in enumerate(selected, start=start_line):
        if len(line) > max_line_chars:
            line = f"{line[:max_line_chars]} ... [+{len(line) - max_line_chars} chars truncated]"
        row = f"{idx:>4} | {line}"
        if numbered and rendered_chars + len(row) + 1 > max_rendered_chars:
            break
        numbered.append(row)
        rendered_chars += len(row) + 1
        actual_end = idx
    header = f"File: {rel_path} (showing lines {start_line}-{actual_end} of {total_lines})\n"
    footer = ""
    if actual_end < total_lines:
        footer = f"\n... ({total_lines - actual_end} more lines; call read_file with start_line={actual_end + 1})"
    return ToolExecutionResult(
        output=header + "\n".join(numbered) + footer,
        metadata={"path": rel_path, "total_lines": total_lines, "end_line": actual_end},
    )


_POST_EDIT_SUFFIXES = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".yaml", ".yml"})


async def _append_post_edit_diagnostics(
    ctx: ToolContext,
    rel_paths: list[str],
    result: ToolExecutionResult,
) -> ToolExecutionResult:
    """Attach fast diagnostics only when `error_count > 0`; clean writes keep byte-identical output."""
    # Push freshly written content to any already-running LSP server so publishDiagnostics is current
    # before fast diagnostics merge its cache (never spawns a new server just for a write).
    for rel in rel_paths:
        try:
            mgr = getattr(ctx, "lsp_manager", None)
            if mgr is None:
                from forge_agent.lsp.manager import get_lsp_manager

                mgr = get_lsp_manager()
            await mgr.notify_file_changed(
                ctx.workspace_root, rel, deny_data_dirs=getattr(ctx, "deny_data_dirs", ()) or None
            )
        except Exception:
            pass
    if not getattr(ctx, "post_edit_diagnostics", True):
        return result
    candidates = [p for p in rel_paths if Path(p).suffix.lower() in _POST_EDIT_SUFFIXES]
    if not candidates:
        return result
    reports = await asyncio.gather(
        *(
            run_fast_file_diagnostics(
                ctx.workspace_root,
                p,
                timeout=1.5,
                lsp_manager=getattr(ctx, "lsp_manager", None),
                deny_data_dirs=getattr(ctx, "deny_data_dirs", ()) or None,
            )
            for p in candidates
        ),
        return_exceptions=True,
    )
    sections: list[str] = []
    diag_dicts: list[dict[str, Any]] = []
    total_errors = 0
    for rel, rep in zip(candidates, reports):
        if not isinstance(rep, DiagnosticReport):
            continue
        if rep.error_count > 0:
            total_errors += rep.error_count
            feedback = rep.format_compact_feedback(max_items=8)
            sections.append(
                f"[Post-Edit Diagnostics: {rep.error_count} error(s) detected in '{rep.target}']"
                + (f"\n{feedback}" if feedback else "")
            )
            diag_dicts.extend(d.to_dict() for d in rep.items)
    if total_errors <= 0 or not sections:
        return result
    metadata = {
        **result.metadata,
        "diagnostics": diag_dicts,
        "diagnostics_error_count": total_errors,
    }
    return ToolExecutionResult(
        output=result.output.rstrip() + "\n\n" + "\n".join(sections),
        is_error=result.is_error,
        metadata=metadata,
    )


async def _write_file(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(args.get("path", "")).strip()
    content = str(args.get("content", ""))
    if not rel_path:
        return ToolExecutionResult(output="Error: 'path' is required.", is_error=True)

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    sec_err = _check_resolved_secret_path(target, rel_path, ctx)
    if sec_err:
        return ToolExecutionResult(output=sec_err, is_error=True)
    stale_err = _check_stale_read(target, rel_path, ctx)
    if stale_err:
        return ToolExecutionResult(output=stale_err, is_error=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    _write_text_preserve_eol(target, content)
    _record_fingerprint(target, ctx)
    line_count = len(content.splitlines())
    return await _append_post_edit_diagnostics(
        ctx,
        [rel_path],
        ToolExecutionResult(
            output=f"Wrote {len(content)} chars ({line_count} lines) to '{rel_path}'.",
            metadata={"path": rel_path, "chars": len(content), "lines": line_count},
        ),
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


def _find_occurrence_lines(text: str, needle: str, limit: int = 8) -> list[int]:
    """Return 1-based line numbers where `needle` starts in `text`."""
    lines_found: list[int] = []
    pos = 0
    while len(lines_found) < limit:
        idx = text.find(needle, pos)
        if idx == -1:
            break
        lines_found.append(text.count("\n", 0, idx) + 1)
        pos = idx + max(1, len(needle))
    return lines_found


def _suggest_closest_line(original: str, old_text: str) -> str:
    """Return a concise closest-line hint when `edit_file` cannot locate `old_text`."""
    redact_hint = (
        " Note: 'old_text' contains '[REDACTED:...]', which was masked in transit by the security redactor "
        "(not literal file text); anchor 'old_text' on unredacted lines instead."
        if "[REDACTED:" in old_text
        else ""
    )
    probe = next((ln.strip() for ln in old_text.splitlines() if ln.strip()), "")
    if not probe:
        return redact_hint
    best_ratio = 0.0
    best_ln = 0
    best_text = ""
    for lineno, line in enumerate(original.splitlines(), start=1):
        cand = line.strip()
        if not cand:
            continue
        ratio = difflib.SequenceMatcher(None, probe, cand).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_ln = lineno
            best_text = cand
    if best_ratio >= 0.55 and best_ln > 0:
        return f"{redact_hint} Closest line is L{best_ln}: {best_text[:140]!r}"
    return redact_hint


async def _edit_file(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(args.get("path", "")).strip()
    old_text = str(args.get("old_text", ""))
    new_text = str(args.get("new_text", ""))
    replace_all = bool(args.get("replace_all", False))
    if not rel_path or not old_text:
        return ToolExecutionResult(
            output="Error: 'path' and non-empty 'old_text' are required.", is_error=True
        )

    target = resolve_safe_path(ctx.workspace_root, rel_path)
    sec_err = _check_resolved_secret_path(target, rel_path, ctx)
    if sec_err:
        return ToolExecutionResult(output=sec_err, is_error=True)
    if not target.exists() or target.is_dir():
        return ToolExecutionResult(output=f"Error: file '{rel_path}' not found.", is_error=True)
    bin_err = _check_binary_or_huge_file(target, rel_path)
    if bin_err:
        return ToolExecutionResult(output=bin_err, is_error=True)
    stale_err = _check_stale_read(target, rel_path, ctx)
    if stale_err:
        return ToolExecutionResult(output=stale_err, is_error=True)

    original = _read_text_preserve_eol(target)
    occurrences = original.count(old_text)
    match_mode = "exact"
    replacements_made = 1

    if occurrences == 1:
        idx0 = original.find(old_text)
        updated = _replace_spans_preserve_eol(original, [(idx0, idx0 + len(old_text))], new_text)
    elif occurrences > 1:
        if replace_all:
            spans: list[tuple[int, int]] = []
            pos = 0
            while True:
                hit = original.find(old_text, pos)
                if hit == -1:
                    break
                spans.append((hit, hit + len(old_text)))
                pos = hit + len(old_text)
            updated = _replace_spans_preserve_eol(original, spans, new_text)
            match_mode = "replace_all"
            replacements_made = occurrences
        else:
            hit_lines = _find_occurrence_lines(original, old_text)
            loc_hint = ", ".join(f"L{n}" for n in hit_lines)
            return ToolExecutionResult(
                output=(
                    f"Error: 'old_text' matched {occurrences} places in '{rel_path}' (lines: {loc_hint}). "
                    "Provide more surrounding context or pass replace_all=true to replace every occurrence."
                ),
                is_error=True,
            )
    else:
        if replace_all:
            lf_spans = _find_lf_spans(original, old_text)
            if lf_spans:
                updated = _replace_spans_preserve_eol(original, lf_spans, new_text)
                match_mode = "replace_all"
                replacements_made = len(lf_spans)
            else:
                hint = _suggest_closest_line(original, old_text)
                return ToolExecutionResult(
                    output=f"Error: 'old_text' not found in '{rel_path}'.{hint} Read the file first to verify exact text.",
                    is_error=True,
                )
        else:
            fuzzy = _locate_fuzzy_block(original, old_text)
            if fuzzy is None:
                hint = _suggest_closest_line(original, old_text)
                return ToolExecutionResult(
                    output=f"Error: 'old_text' not found in '{rel_path}'.{hint} Read the file first to verify exact text.",
                    is_error=True,
                )
            start_idx, end_idx, match_mode = fuzzy
            if match_mode == "line_ending_normalized":
                lf_spans = _find_lf_spans(original, old_text)
                updated = _replace_spans_preserve_eol(original, lf_spans[:1], new_text)
            else:
                updated = _replace_spans_preserve_eol(original, [(start_idx, end_idx)], new_text)

    _write_text_preserve_eol(target, updated)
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
    mode_note = (
        f" (replace_all={replacements_made})"
        if match_mode == "replace_all"
        else (f" (match={match_mode})" if match_mode != "exact" else "")
    )
    return await _append_post_edit_diagnostics(
        ctx,
        [rel_path],
        ToolExecutionResult(
            output=f"Edited '{rel_path}' successfully{mode_note}.{note_suffix}\n```diff\n{diff_text}```",
            metadata={
                "path": rel_path,
                "diff": diff_text,
                "match_mode": match_mode,
                "replacements": replacements_made,
                "syntax_ok": syntax_ok,
            },
        ),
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
    sec_err = _check_resolved_secret_path(target, rel_path, ctx)
    if sec_err:
        return ToolExecutionResult(output=sec_err, is_error=True)
    if not target.exists() or target.is_dir():
        return ToolExecutionResult(output=f"Error: file '{rel_path}' not found.", is_error=True)
    bin_err = _check_binary_or_huge_file(target, rel_path)
    if bin_err:
        return ToolExecutionResult(output=bin_err, is_error=True)
    stale_err = _check_stale_read(target, rel_path, ctx)
    if stale_err:
        return ToolExecutionResult(output=stale_err, is_error=True)

    original = _read_text_preserve_eol(target)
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
            idx0 = working.find(old_text)
            working = _replace_spans_preserve_eol(working, [(idx0, idx0 + len(old_text))], new_text)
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
            if mode == "line_ending_normalized":
                lf_spans = _find_lf_spans(working, old_text)
                working = _replace_spans_preserve_eol(working, lf_spans[:1], new_text)
            else:
                working = _replace_spans_preserve_eol(working, [(start_idx, end_idx)], new_text)
            modes.append(mode)

    _write_text_preserve_eol(target, working)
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
    return await _append_post_edit_diagnostics(
        ctx,
        [rel_path],
        ToolExecutionResult(
            output=f"Applied {len(edits)} atomic edits to '{rel_path}'.{note_suffix}\n```diff\n{diff_text}```",
            metadata={
                "path": rel_path,
                "diff": diff_text,
                "edits_count": len(edits),
                "match_modes": modes,
                "syntax_ok": syntax_ok,
            },
        ),
    )


def _clean_diff_path(raw: str) -> str:
    cleaned = raw.strip().split("\t", 1)[0].strip()
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    return cleaned


def _parse_hunks_block(lines: list[str], start_idx: int) -> tuple[list[dict[str, Any]], int]:
    """Parse numbered (`@@ -a,b +c,d @@`) and numberless Codex-style (`@@` / `@@ hint`) hunks."""
    hunks: list[dict[str, Any]] = []
    i = start_idx
    n = len(lines)
    while i < n:
        cur = lines[i]
        if cur.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            break
        if cur.startswith(("diff --git ", "*** Begin Patch", "*** End Patch", "*** Update File:", "*** Add File:", "*** Delete File:")):
            break
        m = _HUNK_HEADER_RE.match(cur)
        if m:
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            i += 1
            hunk_lines: list[str] = []
            rem_old = old_count
            rem_new = new_count
            while i < n and (rem_old > 0 or rem_new > 0):
                hl = lines[i]
                if hl == "@@" or hl.startswith("@@ ") or hl.startswith(("diff --git ", "*** End Patch", "*** Update File:", "*** Add File:", "*** Delete File:")):
                    break
                if hl.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
                    break
                if hl.startswith("\\ No newline at end of file"):
                    i += 1
                    continue
                if hl.startswith(" ") and rem_old > 0 and rem_new > 0:
                    hunk_lines.append(hl)
                    rem_old -= 1
                    rem_new -= 1
                elif hl.startswith("-") and rem_old > 0:
                    hunk_lines.append(hl)
                    rem_old -= 1
                elif hl.startswith("+") and rem_new > 0:
                    hunk_lines.append(hl)
                    rem_new -= 1
                elif hl == "" and rem_old > 0 and rem_new > 0:
                    hunk_lines.append(" ")
                    rem_old -= 1
                    rem_new -= 1
                else:
                    break
                i += 1
            hunks.append(
                {
                    "old_start": old_start,
                    "old_count": old_count,
                    "new_start": new_start,
                    "new_count": new_count,
                    "context_hint": "",
                    "lines": hunk_lines,
                }
            )
            continue
        if cur == "@@" or cur.startswith("@@ "):
            hint = cur[2:].strip()
            if hint.endswith("@@"):
                hint = hint[:-2].strip()
            i += 1
            hunk_lines = []
            while i < n:
                hl = lines[i]
                if hl == "@@" or hl.startswith("@@ ") or hl.startswith(("diff --git ", "*** End Patch", "*** Update File:", "*** Add File:", "*** Delete File:")):
                    break
                if hl.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
                    break
                if hl.startswith("\\ No newline at end of file"):
                    i += 1
                    continue
                if hl.startswith((" ", "-", "+")):
                    hunk_lines.append(hl)
                elif hl == "":
                    # Keep blank context lines only if followed by more hunk content
                    nxt_idx = i + 1
                    if nxt_idx < n and lines[nxt_idx].startswith((" ", "-", "+")):
                        hunk_lines.append(" ")
                    else:
                        i += 1
                        break
                else:
                    break
                i += 1
            if hunk_lines:
                old_cnt = sum(1 for hl in hunk_lines if hl[0] in (" ", "-"))
                new_cnt = sum(1 for hl in hunk_lines if hl[0] in (" ", "+"))
                hunks.append(
                    {
                        "old_start": None,
                        "old_count": old_cnt,
                        "new_start": None,
                        "new_count": new_cnt,
                        "context_hint": hint,
                        "lines": hunk_lines,
                    }
                )
            continue
        i += 1
    return hunks, i


def _parse_unified_diff(patch_text: str) -> list[dict[str, Any]]:
    """Parse standard multi-file Unified Diff and Codex `*** Begin Patch` formats into file patches & hunks."""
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
            hunks, i = _parse_hunks_block(lines, i)
            files.append({"old_path": old_path, "new_path": new_path, "hunks": hunks})
            continue
        if line.startswith("*** Update File:"):
            rel = _clean_diff_path(line.split(":", 1)[1])
            i += 1
            new_rel = rel
            if i < n and lines[i].startswith("*** Move to:"):
                new_rel = _clean_diff_path(lines[i].split(":", 1)[1])
                i += 1
            hunks, i = _parse_hunks_block(lines, i)
            files.append({"old_path": rel, "new_path": new_rel, "hunks": hunks})
            continue
        if line.startswith("*** Add File:"):
            rel = _clean_diff_path(line.split(":", 1)[1])
            i += 1
            add_lines: list[str] = []
            while i < n:
                hl = lines[i]
                if hl.startswith(("*** End Patch", "*** Update File:", "*** Add File:", "*** Delete File:", "diff --git ")):
                    break
                if hl.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
                    break
                if hl.startswith("+"):
                    add_lines.append(hl)
                elif hl == "":
                    add_lines.append("+")
                else:
                    break
                i += 1
            hunks = (
                [
                    {
                        "old_start": 0,
                        "old_count": 0,
                        "new_start": 1,
                        "new_count": len(add_lines),
                        "context_hint": "",
                        "lines": add_lines,
                    }
                ]
                if add_lines
                else []
            )
            files.append({"old_path": "/dev/null", "new_path": rel, "hunks": hunks})
            continue
        if line.startswith("*** Delete File:"):
            rel = _clean_diff_path(line.split(":", 1)[1])
            i += 1
            files.append({"old_path": rel, "new_path": "/dev/null", "hunks": []})
            continue
        i += 1
    return files


def _apply_hunks_to_text(original: str, hunks: list[dict[str, Any]], rel_path: str) -> str:
    """Apply parsed unified diff hunks (numbered or Codex numberless `@@`) with offset/whitespace tolerance."""
    had_trailing_nl = original.endswith("\n") or original == ""
    eol = _detect_dominant_eol(original)
    src_lines = original.replace("\r\n", "\n").splitlines()
    offset = 0

    for idx, hunk in enumerate(hunks, start=1):
        old_block = [hl[1:] for hl in hunk["lines"] if hl[0] in (" ", "-")]
        new_block = [hl[1:] for hl in hunk["lines"] if hl[0] in (" ", "+")]
        block_len = len(old_block)
        old_start = hunk.get("old_start")
        hint = str(hunk.get("context_hint") or "").strip()

        match_pos: int | None = None
        if old_start is None:
            # Numberless Codex-style `@@` / `@@ <hint>` hunk: locate uniquely by content
            if block_len == 0:
                if len(src_lines) == 0:
                    match_pos = 0
                else:
                    raise ValueError(
                        f"Hunk #{idx} in '{rel_path}' has no line numbers and no context lines to locate insertion."
                    )
            else:
                all_hits = [
                    pos
                    for pos in range(len(src_lines) - block_len + 1)
                    if src_lines[pos : pos + block_len] == old_block
                ]
                if not all_hits:
                    stripped_old = [ln.rstrip() for ln in old_block]
                    all_hits = [
                        pos
                        for pos in range(len(src_lines) - block_len + 1)
                        if [ln.rstrip() for ln in src_lines[pos : pos + block_len]] == stripped_old
                    ]
                if len(all_hits) == 1:
                    match_pos = all_hits[0]
                elif len(all_hits) > 1 and hint:
                    hint_rows = [r for r, ln in enumerate(src_lines) if hint in ln]
                    after_hint = [p for p in all_hits if any(p >= r for r in hint_rows)]
                    if len(after_hint) == 1:
                        match_pos = after_hint[0]
                if match_pos is None and len(all_hits) > 1:
                    raise ValueError(
                        f"Hunk #{idx} matched {len(all_hits)} locations in '{rel_path}'; "
                        "include more context lines or explicit `@@ -start,count +start,count @@` headers."
                    )
        else:
            # In unified diff (`-U0`), pure insertions use `@@ -N,0 +N+1,K @@` meaning "insert AFTER line N"
            # (so 0-based insert index is `N`, NOT `N - 1`; `N = 0` inserts at top index 0).
            expected = (
                max(0, old_start + offset)
                if block_len == 0
                else max(0, old_start - 1 + offset)
            )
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
            loc_desc = f"near line {old_start}" if old_start is not None else "(numberless @@ hunk)"
            raise ValueError(
                f"Hunk #{idx} could not be matched cleanly in '{rel_path}' {loc_desc}."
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

    # (rel_path, target, original, updated, from_rel, unlink_source)
    staged: list[tuple[str, Path, str, str, str, Path | None]] = []
    staged_by_key: dict[str, int] = {}
    moved_away_keys: set[str] = set()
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
        sec_err = _check_resolved_secret_path(target, rel_path, ctx)
        if sec_err:
            return ToolExecutionResult(output=sec_err, is_error=True)

        target_key = str(target.resolve())
        src_target: Path | None = None
        src_key: str | None = None
        is_rename = False
        if not is_create and old_p and new_p and old_p != new_p:
            cand_src = resolve_safe_path(ctx.workspace_root, old_p)
            src_sec_err = _check_resolved_secret_path(cand_src, old_p, ctx)
            if src_sec_err:
                return ToolExecutionResult(output=src_sec_err, is_error=True)
            cand_src_key = str(cand_src.resolve())
            if cand_src_key != target_key:
                is_rename = True
                src_target = cand_src
                src_key = cand_src_key

        if is_rename and src_target is not None and src_key is not None:
            if src_key in moved_away_keys:
                return ToolExecutionResult(
                    output=f"Error: '{old_p}' was already moved by an earlier patch section. Aborted atomically.",
                    is_error=True,
                )
            if target.exists() and target.is_dir():
                return ToolExecutionResult(
                    output=f"Error: rename destination '{rel_path}' is a directory. Aborted atomically.",
                    is_error=True,
                )
            src_prev_idx = staged_by_key.get(src_key)
            if src_prev_idx is not None:
                _, _, orig_baseline, base_text, orig_from_rel, prev_unlink = staged[src_prev_idx]
                from_rel = orig_from_rel
                unlink_src = prev_unlink if prev_unlink is not None else src_target
            else:
                if not src_target.exists() or src_target.is_dir():
                    return ToolExecutionResult(
                        output=f"Error: file '{old_p}' not found. Aborted atomically.",
                        is_error=True,
                    )
                bin_err = _check_binary_or_huge_file(src_target, old_p)
                if bin_err:
                    return ToolExecutionResult(output=bin_err, is_error=True)
                stale_err = _check_stale_read(src_target, old_p, ctx)
                if stale_err:
                    return ToolExecutionResult(output=stale_err, is_error=True)
                orig_baseline = _read_text_preserve_eol(src_target)
                base_text = orig_baseline
                from_rel = old_p
                unlink_src = src_target

            if target.exists() and target_key not in staged_by_key:
                dst_stale = _check_stale_read(target, rel_path, ctx)
                if dst_stale:
                    return ToolExecutionResult(output=dst_stale, is_error=True)

            try:
                updated = (
                    _apply_hunks_to_text(base_text, fpatch["hunks"], old_p)
                    if fpatch["hunks"]
                    else base_text
                )
            except ValueError as exc:
                return ToolExecutionResult(
                    output=f"Error: {exc} Aborted atomically — no files were modified.",
                    is_error=True,
                )
            moved_away_keys.add(src_key)
            if src_prev_idx is not None:
                staged[src_prev_idx] = (rel_path, target, orig_baseline, updated, from_rel, unlink_src)
                staged_by_key.pop(src_key, None)
                staged_by_key[target_key] = src_prev_idx
            else:
                dst_prev_idx = staged_by_key.get(target_key)
                if dst_prev_idx is not None:
                    staged[dst_prev_idx] = (rel_path, target, orig_baseline, updated, from_rel, unlink_src)
                else:
                    staged_by_key[target_key] = len(staged)
                    staged.append((rel_path, target, orig_baseline, updated, from_rel, unlink_src))
            continue

        prev_idx = staged_by_key.get(target_key)
        prev_from_rel = rel_path
        prev_unlink: Path | None = None
        if prev_idx is not None:
            if is_create:
                return ToolExecutionResult(
                    output=f"Error: cannot create '{rel_path}' because an earlier patch section already targets it. Aborted atomically.",
                    is_error=True,
                )
            _, _, orig_baseline, base_text, prev_from_rel, prev_unlink = staged[prev_idx]
        elif is_create:
            if target.exists() and target_key not in moved_away_keys:
                return ToolExecutionResult(
                    output=(
                        f"Error: cannot create '{rel_path}' via /dev/null patch because it already exists. "
                        "Read the file and patch it normally (or use write_file after reading). Aborted atomically."
                    ),
                    is_error=True,
                )
            orig_baseline = ""
            base_text = ""
        else:
            if target_key in moved_away_keys:
                return ToolExecutionResult(
                    output=f"Error: '{rel_path}' was already moved by an earlier patch section. Aborted atomically.",
                    is_error=True,
                )
            if not target.exists() or target.is_dir():
                return ToolExecutionResult(
                    output=f"Error: file '{rel_path}' not found. Aborted atomically.",
                    is_error=True,
                )
            bin_err = _check_binary_or_huge_file(target, rel_path)
            if bin_err:
                return ToolExecutionResult(output=bin_err, is_error=True)
            stale_err = _check_stale_read(target, rel_path, ctx)
            if stale_err:
                return ToolExecutionResult(output=stale_err, is_error=True)
            orig_baseline = _read_text_preserve_eol(target)
            base_text = orig_baseline

        if not fpatch["hunks"] and not is_create:
            return ToolExecutionResult(
                output=(
                    f"Error: patch for '{rel_path}' contains no valid hunks (`@@ -start,count +start,count @@` or `@@`). "
                    "Aborted atomically — no files were modified."
                ),
                is_error=True,
            )
        try:
            updated = _apply_hunks_to_text(base_text, fpatch["hunks"], rel_path)
        except ValueError as exc:
            return ToolExecutionResult(
                output=f"Error: {exc} Aborted atomically — no files were modified.",
                is_error=True,
            )
        if prev_idx is not None:
            staged[prev_idx] = (rel_path, target, orig_baseline, updated, prev_from_rel, prev_unlink)
        else:
            staged_by_key[target_key] = len(staged)
            staged.append((rel_path, target, orig_baseline, updated, prev_from_rel, prev_unlink))

    # Commit all staged files atomically after all hunks validated; unlink renamed sources ONLY
    # after their replacement destination file is safely written.
    diffs: list[str] = []
    touched: list[str] = []
    written_dst_keys: set[str] = set()
    pending_unlinks: list[Path] = []
    for rel_path, target, original, updated, from_rel, unlink_src in staged:
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_text_preserve_eol(target, updated)
        _record_fingerprint(target, ctx)
        dst_key = str(target.resolve())
        written_dst_keys.add(dst_key)
        if unlink_src is not None and str(unlink_src.resolve()) != dst_key:
            pending_unlinks.append(unlink_src)
        touched.append(rel_path)
        d = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{from_rel}",
                tofile=f"b/{rel_path}",
                n=2,
            )
        )
        if d:
            diffs.append(d)
        elif from_rel != rel_path:
            diffs.append(f"rename from {from_rel}\nrename to {rel_path}\n")

    for old_src in pending_unlinks:
        old_key = str(old_src.resolve())
        if old_key not in written_dst_keys and old_src.exists():
            old_src.unlink()
            ctx.file_fingerprints.pop(old_key, None)

    return await _append_post_edit_diagnostics(
        ctx,
        touched,
        ToolExecutionResult(
            output=f"Applied patch atomically across {len(touched)} file(s): {', '.join(touched)}.\n```diff\n{''.join(diffs)}```",
            metadata={"paths": touched, "path": touched[0] if touched else "", "files_count": len(touched)},
        ),
    )


def _clip_grep_line(raw: str, limit: int = 500) -> str:
    s = raw.strip()
    if len(s) > limit:
        return s[:limit] + "..."
    return s


async def _read_bounded_stream(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> tuple[bytes, bool]:
    """Read up to `max_bytes` from an async pipe without buffering unbounded subprocess output."""
    if stream is None:
        return b"", False
    buf = bytearray()
    truncated = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        remaining = max_bytes - len(buf)
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            buf.extend(chunk[:remaining])
            truncated = True
            break
        buf.extend(chunk)
    return bytes(buf), truncated


async def _rg_grep(
    rg_bin: str,
    pattern: str,
    base: Path,
    workspace_root: Path,
    max_results: int,
    *,
    glob_filter: str = "",
    case_insensitive: bool = False,
    fixed_strings: bool = False,
    context_lines: int = 0,
    files_only: bool = False,
    ctx: ToolContext | None = None,
) -> tuple[list[str], bool] | None:
    """Fast native ripgrep search honoring .gitignore & .forgeignore with deterministic sorting and bounded RAM."""
    ws = workspace_root.resolve()
    allow_container = bool(getattr(ctx, "allow_container_secrets", False)) if ctx is not None else False
    args: list[str] = [
        rg_bin,
        "--color=never",
        "--no-require-git",
        "--sort",
        "path",
        "--max-count",
        str(max_results + 1),
    ]
    if files_only:
        args.append("--files-with-matches")
    else:
        args.append("--json")
        if context_lines > 0:
            args.extend(["-C", str(context_lines)])
    if case_insensitive:
        args.append("--ignore-case")
    if fixed_strings:
        args.append("--fixed-strings")
    if glob_filter:
        args.extend(["--glob", glob_filter])
    # Security exclusions MUST come AFTER user `glob_filter` because ripgrep honors later `--glob` overrides.
    sec_globs = [
        "!.git",
        "!.venv/**",
        "!node_modules/**",
    ]
    if not allow_container:
        sec_globs.extend(
            [
                "!.forge/**",
                "!.env*",
                "!*.pem",
                "!*.key",
                "!*id_rsa*",
                "!*id_ed25519*",
                "!*id_ecdsa*",
                "!*id_dsa*",
                "!.npmrc",
                "!.netrc",
                "!.pypirc",
            ]
        )
    for sec_glob in sec_globs:
        args.extend(["--glob", sec_glob])
    gitignore = ws / ".gitignore"
    if gitignore.is_file():
        args.extend(["--ignore-file", str(gitignore)])
    forgeignore = ws / ".forgeignore"
    if forgeignore.is_file():
        args.extend(["--ignore-file", str(forgeignore)])
    args.extend(["--", pattern, str(base)])
    proc = None
    output_lines: list[str] = []
    match_count = 0
    truncated = False
    early_stopped = False
    max_bytes = 2 * 1024 * 1024

    async def _stream_rg() -> None:
        nonlocal match_count, truncated, early_stopped
        assert proc is not None and proc.stdout is not None
        bytes_read = 0
        pending = b""
        while True:
            chunk = await proc.stdout.read(65536)
            if not chunk:
                break
            bytes_read += len(chunk)
            if bytes_read > max_bytes:
                truncated = True
                early_stopped = True
                break
            data = pending + chunk
            parts = data.split(b"\n")
            pending = parts.pop()
            for raw_b in parts:
                line = raw_b.decode("utf-8", errors="replace").rstrip("\r")
                if not line:
                    continue
                if files_only:
                    fp = Path(line.strip())
                    resolved_fp = (fp if fp.is_absolute() else (ws / fp)).resolve()
                    if _check_resolved_secret_path(resolved_fp, line.strip(), ctx):
                        continue
                    try:
                        rel = resolved_fp.relative_to(ws).as_posix()
                    except Exception:
                        rel = line.strip().replace("\\", "/")
                    match_count += 1
                    if match_count > max_results:
                        truncated = True
                        early_stopped = True
                        return
                    output_lines.append(rel)
                else:
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    ev_type = ev.get("type")
                    if ev_type not in {"match", "context"}:
                        continue
                    ev_data = ev.get("data") or {}
                    p_txt = str((ev_data.get("path") or {}).get("text") or "")
                    if not p_txt:
                        continue
                    fp = Path(p_txt)
                    resolved_fp = (fp if fp.is_absolute() else (ws / fp)).resolve()
                    if _check_resolved_secret_path(resolved_fp, p_txt, ctx):
                        continue
                    try:
                        rel = resolved_fp.relative_to(ws).as_posix()
                    except Exception:
                        rel = p_txt.replace("\\", "/")
                    ln_num = ev_data.get("line_number")
                    txt_obj = ev_data.get("lines") or {}
                    raw_txt = str(txt_obj.get("text") or "")
                    if ev_type == "match":
                        match_count += 1
                        if match_count > max_results:
                            truncated = True
                            early_stopped = True
                            return
                        output_lines.append(f"{rel}:{ln_num}: {_clip_grep_line(raw_txt)}")
                    else:
                        if match_count < max_results or (match_count == max_results and context_lines > 0):
                            output_lines.append(f"{rel}:{ln_num}- {_clip_grep_line(raw_txt)}")
        if pending and not early_stopped:
            line = pending.decode("utf-8", errors="replace").rstrip("\r")
            if line and files_only:
                fp = Path(line.strip())
                resolved_fp = (fp if fp.is_absolute() else (ws / fp)).resolve()
                if not _check_resolved_secret_path(resolved_fp, line.strip(), ctx):
                    try:
                        rel = resolved_fp.relative_to(ws).as_posix()
                    except Exception:
                        rel = line.strip().replace("\\", "/")
                    match_count += 1
                    if match_count > max_results:
                        truncated = True
                    else:
                        output_lines.append(rel)

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(ws),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(_stream_rg(), timeout=15.0)
        if early_stopped and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except (OSError, asyncio.TimeoutError, asyncio.CancelledError) as exc:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
        if isinstance(exc, asyncio.CancelledError):
            raise
        if not early_stopped:
            return None
    finally:
        if proc is not None:
            tr = getattr(proc, "_transport", None)
            if tr is not None:
                try:
                    tr.close()
                except Exception:
                    pass
    # rg exit codes: 0 = matches found, 1 = no matches, 2 = error (e.g. invalid regex)
    if not early_stopped and proc.returncode not in (0, 1):
        return None
    if not early_stopped and proc.returncode == 1 and not output_lines:
        return [], False
    return output_lines, truncated


def _match_glob_filter(rel_posix: str, glob_filter: str) -> bool:
    pat = glob_filter.strip().replace("\\", "/")
    if not pat:
        return True
    return match_posix_glob(rel_posix, pat)


async def _grep_search(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    pattern = str(args.get("pattern", "")).strip()
    subpath = str(args.get("path", ".")).strip() or "."
    max_results = _opt_int(args, "max_results", 100, lo=1, hi=500)
    glob_filter = str(args.get("glob", "") or "").strip()
    case_insensitive = bool(args.get("case_insensitive", False))
    fixed_strings = bool(args.get("fixed_strings", False))
    context_lines = _opt_int(args, "context_lines", 0, lo=0, hi=5)
    files_only = bool(args.get("files_only", False))
    if not pattern:
        return ToolExecutionResult(output="Error: 'pattern' is required.", is_error=True)

    base = resolve_safe_path(ctx.workspace_root, subpath)
    if err := _check_resolved_secret_path(base, subpath, ctx):
        return ToolExecutionResult(output=err, is_error=True)
    if glob_filter and not getattr(ctx, "allow_container_secrets", False):
        from forge_agent.core.hooks import SecurityPolicyHook

        g_clean = glob_filter.lstrip("!*").rstrip(". *")
        if any(pat.search(glob_filter) or pat.search(g_clean) for pat in SecurityPolicyHook.DENY_PATH_PATTERNS) or ".forge" in g_clean.lower():
            return ToolExecutionResult(
                output=f"Error: grep_search glob '{glob_filter}' targeting sensitive secret path is blocked.",
                is_error=True,
            )

    # Prefer native ripgrep (`rg`) when installed for multi-threaded C/Rust speed, with seamless Python fallback
    rg_bin = shutil.which("rg")
    if rg_bin:
        rg_res = await _rg_grep(
            rg_bin,
            pattern,
            base,
            ctx.workspace_root,
            max_results,
            glob_filter=glob_filter,
            case_insensitive=case_insensitive,
            fixed_strings=fixed_strings,
            context_lines=context_lines,
            files_only=files_only,
            ctx=ctx,
        )
        if rg_res is not None:
            rg_hits, rg_truncated = rg_res
            if not rg_hits:
                return ToolExecutionResult(
                    output=f"No matches found for '{pattern}' under '{subpath}'.",
                    metadata={"match_count": 0, "truncated": False, "engine": "ripgrep"},
                )
            footer = (
                f"\n... (truncated at {max_results} matches; narrow with path or glob to see all matches)"
                if rg_truncated
                else ""
            )
            return ToolExecutionResult(
                output="\n".join(rg_hits) + footer,
                metadata={"match_count": len(rg_hits), "truncated": rg_truncated, "engine": "ripgrep"},
            )

    rx_flags = re.IGNORECASE if case_insensitive else 0
    if fixed_strings:
        regex = re.compile(re.escape(pattern), rx_flags)
    else:
        try:
            regex = re.compile(pattern, rx_flags)
        except re.error:
            regex = re.compile(re.escape(pattern), rx_flags)

    matches: list[str] = []
    matched_count = 0
    truncated = False
    files: list[Path]
    if base.is_file():
        files = [base]
    else:
        files = [p for _, p in iter_workspace_files(ctx.workspace_root, base=base)]

    for file_path in files:
        rel = file_path.relative_to(ctx.workspace_root.resolve()).as_posix()
        if glob_filter and not _match_glob_filter(rel, glob_filter):
            continue
        if _check_resolved_secret_path(file_path, rel, ctx):
            continue
        try:
            if file_path.stat().st_size > 1_000_000:
                continue
            with file_path.open("rb") as fh:
                sample = fh.read(4096)
            if b"\x00" in sample:
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        file_lines = text.splitlines()
        hit_indices = [idx for idx, ln in enumerate(file_lines) if regex.search(ln)]
        if not hit_indices:
            continue
        if files_only:
            matched_count += 1
            if matched_count > max_results:
                truncated = True
                break
            matches.append(rel)
            continue
        if context_lines > 0:
            emitted_idx: set[int] = set()
            hit_set = set(hit_indices)
            for idx in hit_indices:
                matched_count += 1
                if matched_count > max_results:
                    truncated = True
                    break
                lo = max(0, idx - context_lines)
                hi = min(len(file_lines) - 1, idx + context_lines)
                for j in range(lo, hi + 1):
                    if j in emitted_idx:
                        continue
                    emitted_idx.add(j)
                    sep = ":" if j in hit_set else "-"
                    matches.append(f"{rel}:{j + 1}{sep} {_clip_grep_line(file_lines[j])}")
            if truncated:
                break
        else:
            for idx in hit_indices:
                matched_count += 1
                if matched_count > max_results:
                    truncated = True
                    break
                matches.append(f"{rel}:{idx + 1}: {_clip_grep_line(file_lines[idx])}")
            if truncated:
                break

    if not matches:
        return ToolExecutionResult(
            output=f"No matches found for '{pattern}' under '{subpath}'.",
            metadata={"match_count": 0, "truncated": False, "engine": "python"},
        )
    footer = (
        f"\n... (truncated at {max_results} matches; narrow with path or glob to see all matches)"
        if truncated
        else ""
    )
    return ToolExecutionResult(
        output="\n".join(matches) + footer,
        metadata={"match_count": len(matches), "truncated": truncated, "engine": "python"},
    )


async def _glob_files(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Fast cross-platform workspace glob file finder (ignores .git/.venv/node_modules)."""
    pattern = str(args.get("pattern", "**/*")).strip() or "**/*"
    subpath = str(args.get("path", ".")).strip() or "."
    max_results = _opt_int(args, "max_results", 200, lo=1, hi=1000)

    base = resolve_safe_path(ctx.workspace_root, subpath)
    if err := _check_resolved_secret_path(base, subpath, ctx):
        return ToolExecutionResult(output=err, is_error=True)
    if not base.exists():
        return ToolExecutionResult(output=f"Error: path '{subpath}' does not exist.", is_error=True)

    root = ctx.workspace_root.resolve()
    matches: list[str] = []
    total_matched = 0
    # Normalize simple filename globs like "*.py" to match recursively under base
    match_full = "/" in pattern or "\\" in pattern or "**" in pattern
    norm_pat = pattern.replace("\\", "/")

    for rel_str, p in iter_workspace_files(root, base=base):
        rel_from_base = p.relative_to(base.resolve()).as_posix()
        matched = (
            match_posix_glob(rel_from_base, norm_pat)
            if match_full
            else fnmatch.fnmatchcase(p.name, norm_pat)
        )
        if matched:
            total_matched += 1
            if len(matches) < max_results:
                matches.append(rel_str)

    if not matches:
        return ToolExecutionResult(
            output=f"No files matched pattern '{pattern}' under '{subpath}'.",
            metadata={"match_count": 0, "total_matched": 0},
        )
    truncated = total_matched > max_results
    suffix = (
        f"\n... (showing {len(matches)} of {total_matched} matched files; narrow pattern or path)"
        if truncated
        else ""
    )
    return ToolExecutionResult(
        output="\n".join(matches) + suffix,
        metadata={"match_count": len(matches), "total_matched": total_matched, "truncated": truncated, "pattern": pattern},
    )


async def _run_bash(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    command = str(args.get("command", "")).strip()
    timeout = _opt_int(args, "timeout", 30, lo=1, hi=600)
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
        _, initial = get_process_manager().read_output(mp.id, tail_lines=50)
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
                            "delta": redact_text(chunk),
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
    tail_lines = _opt_int(args, "tail_lines", 100, lo=1, hi=1000)
    since_line_raw = args.get("since_line")
    since_line: int | None = None
    if since_line_raw is not None and not isinstance(since_line_raw, bool):
        parsed_since = _opt_int(args, "since_line", -1, lo=-1)
        if parsed_since >= 0:
            since_line = parsed_since
    if not pid:
        return ToolExecutionResult(output="Error: 'process_id' is required.", is_error=True)
    mp, text, actual_next_line, dropped = get_process_manager().read_output_window(
        pid, tail_lines=tail_lines, since_line=since_line
    )
    if mp is None or (ctx.run_id and mp.run_id and mp.run_id != ctx.run_id):
        return ToolExecutionResult(output=f"Error: background process '{pid}' not found.", is_error=True)
    summary = mp.status_summary()
    header = (
        f"[process={mp.id}] running={mp.running} exit_code={mp.proc.returncode} "
        f"uptime={summary['uptime_sec']}s next_line={actual_next_line} total_lines={summary['total_lines']}"
    )
    if dropped > 0:
        header += f"\n[Note: {dropped} earlier line(s) evicted from 4000-line ring buffer]"
    body = text.strip() or "(no new output)"
    return ToolExecutionResult(
        output=f"{header}\n{body}",
        metadata={**summary, "next_line": actual_next_line, "dropped_lines": dropped},
    )


async def _process_list(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    procs = get_process_manager().list_processes(run_id=ctx.run_id)
    if not procs:
        return ToolExecutionResult(output="(no background processes in this run)", metadata={"processes": []})
    lines = [f"Background processes ({len(procs)}):"]
    for p in procs:
        lines.append(
            f"- {p['process_id']} (pid={p['pid']}) running={p['running']} "
            f"exit={p['exit_code']} uptime={p['uptime_sec']}s lines={p['total_lines']} cmd={p['command'][:80]}"
        )
    return ToolExecutionResult(output="\n".join(lines), metadata={"processes": procs})


async def _process_kill(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    pid = str(args.get("process_id", "")).strip()
    if not pid:
        return ToolExecutionResult(output="Error: 'process_id' is required.", is_error=True)
    mp = get_process_manager().get(pid)
    if mp is None or (ctx.run_id and mp.run_id and mp.run_id != ctx.run_id):
        return ToolExecutionResult(output=f"Error: background process '{pid}' not found.", is_error=True)
    ok = await get_process_manager().kill(pid)
    if not ok:
        return ToolExecutionResult(output=f"Error: background process '{pid}' not found.", is_error=True)
    return ToolExecutionResult(output=f"Terminated background process '{pid}'.", metadata={"process_id": pid})


async def _repo_map(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    query = str(args.get("query", "")).strip()
    max_files = _opt_int(args, "max_files", 40, lo=1, hi=120)
    max_chars = _opt_int(args, "max_chars", 8000, lo=400, hi=30_000)
    res = build_repo_map(
        ctx.workspace_root,
        query=query,
        max_files=max_files,
        max_chars=max_chars,
        deny_data_dirs=getattr(ctx, "deny_data_dirs", ()) or None,
    )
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


async def _codebase_search(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    query = str(args.get("query") or "").strip()
    if not query:
        return ToolExecutionResult(output="Error: 'query' is required.", is_error=True)
    query = query[:1000]
    top_k = _opt_int(args, "top_k", 8, lo=1, hi=20)
    raw_path = str(args.get("path") or "").strip()
    ws = ctx.workspace_root
    try:
        target = resolve_safe_path(ws, raw_path or ".")
    except PermissionError as exc:
        return ToolExecutionResult(output=f"Error: {redact_text(str(exc))}", is_error=True)
    if not target.exists():
        return ToolExecutionResult(
            output=f"Error: path '{raw_path}' does not exist under the workspace.",
            is_error=True,
        )
    if raw_path and raw_path != ".":
        secret_err = _check_resolved_secret_path(target, raw_path, ctx)
        if secret_err:
            return ToolExecutionResult(output=secret_err, is_error=True)
    ws_res = ws.resolve()
    prefix = ""
    if target != ws_res:
        try:
            rel_prefix = target.relative_to(ws_res).as_posix()
        except ValueError:
            return ToolExecutionResult(
                output="Error: search path escapes the workspace root.", is_error=True
            )
        prefix = rel_prefix + ("/" if target.is_dir() else "")

    def _run() -> tuple[WorkspaceCodeIndex, Any, list[Any]]:
        idx = WorkspaceCodeIndex(
            ws_res,
            deny_data_dirs=getattr(ctx, "deny_data_dirs", ()) or None,
        )
        sync = idx.sync_incremental()
        hits = idx.search(query, top_k=top_k, path_prefix=prefix)
        return idx, sync, hits

    try:
        idx, sync, hits = await asyncio.to_thread(_run)
    except Exception as exc:
        return ToolExecutionResult(
            output=f"Error: codebase index/search failed: {redact_text(f'{type(exc).__name__}: {exc}')[:300]}",
            is_error=True,
        )
    if not hits:
        return ToolExecutionResult(
            output=(
                f"[Codebase Search] query='{redact_text(query)}' — no matches "
                f"(indexed_files={sync.indexed_files}, chunks_written={sync.chunks_written}, "
                f"truncated={sync.truncated}). Try broader keywords or call again after editing."
            ),
            metadata={
                "backend": "fts5+pagerank",
                "query": query,
                "path_prefix": prefix,
                "hit_count": 0,
                "hits": [],
                "sync": sync.to_dict(),
                "index_db": str(idx.index_db_path),
                "secrets_redacted": 0,
            },
        )
    header = (
        f"[Codebase Search] query='{redact_text(query)}' hits={len(hits)} "
        f"(backend: fts5+pagerank) indexed_files={sync.indexed_files} "
        f"reparsed={sync.reparsed_files} truncated={sync.truncated}"
    )
    lines: list[str] = [header]
    used = len(header)
    output_truncated = False
    secrets_redacted = 0
    max_output = 8000
    for i, h in enumerate(hits, start=1):
        sym_label = h.symbol_name or "(block)"
        head_lines = [
            f"{i}. {h.rel_path}:{h.start_line}-{h.end_line} [{h.kind}] {sym_label} "
            f"(score={h.score:.4f}, pagerank={h.pagerank:.4f})"
        ]
        if h.signature:
            head_lines.append(f"   sig: {redact_text(h.signature)[:240]}")
        snippet = redact_text(h.snippet)
        snippet_line = "   " + snippet
        entry = "\n".join([*head_lines, snippet_line])
        if used + 2 + len(entry) > max_output:
            remaining = max_output - used - 2 - sum(len(x) + 1 for x in head_lines) - 4
            if remaining >= 80:
                snippet_line = "   " + snippet[:remaining] + "…"
                entry = "\n".join([*head_lines, snippet_line])
                lines.append(entry)
                used += len(entry) + 2
            output_truncated = True
            break
        lines.append(entry)
        used += len(entry) + 2
        secrets_redacted += int(h.secrets_redacted or 0)
    if output_truncated:
        lines.append("... (output truncated at 8000 chars)")
    output = "\n".join(lines)
    if len(output) > max_output:
        output = output[: max_output - 1] + "…"
    return ToolExecutionResult(
        output=output,
        metadata={
            "backend": "fts5+pagerank",
            "query": query,
            "path_prefix": prefix,
            "top_k": top_k,
            "hit_count": len(hits),
            "hits": [h.to_dict() for h in hits],
            "sync": sync.to_dict(),
            "index_db": str(idx.index_db_path),
            "secrets_redacted": secrets_redacted,
            "output_truncated": output_truncated,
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
        if len(raw_todos) > 100:
            return ToolExecutionResult(
                output="Invalid task checklist: maximum 100 tasks allowed.",
                is_error=True,
            )
        bounded_todos = [
            {**t, "content": str(t.get("content") or "")[:500]} if isinstance(t, dict) else t
            for t in raw_todos
        ]
        try:
            saved = store.set_todos(ctx.session_id, bounded_todos)
        except ValueError as exc:
            return ToolExecutionResult(output=f"Invalid task checklist: {exc}", is_error=True)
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
            deps = ", ".join(t.get("depends_on", []))
            suffix = f" (depends on {deps})" if deps else ""
            lines.append(f"  {icon.get(t['status'], '[ ]')} [{t['id']}] {t['content']}{suffix}")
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
                            "depends_on": {
                                "type": "array", "items": {"type": "string"},
                                "description": "Prerequisite task IDs. Stay pending until all are completed.",
                            },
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
        read_only=False,  # Checklist updates are barriers before linked delegations.
    )


async def _lsp_diagnostics(arguments: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    rel_path = str(arguments.get("path") or "").strip() or None
    raw_timeout = arguments.get("timeout")
    try:
        timeout_val = 25.0 if (raw_timeout is None or isinstance(raw_timeout, bool)) else float(raw_timeout)
    except (TypeError, ValueError):
        timeout_val = 25.0
    timeout = min(60.0, max(5.0, timeout_val)) if timeout_val == timeout_val else 25.0
    report = await run_diagnostics(
        ctx.workspace_root,
        rel_path=rel_path,
        timeout=timeout,
        lsp_manager=getattr(ctx, "lsp_manager", None),
        deny_data_dirs=getattr(ctx, "deny_data_dirs", ()) or None,
    )
    return ToolExecutionResult(
        output=report.format_text(),
        is_error=False,
        metadata={
            "target": report.target,
            "providers": report.providers_used,
            "providers_timed_out": report.providers_timed_out,
            "files_capped": report.files_capped,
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


def _format_lsp_locations(locs: list[dict[str, Any]], header: str, max_results: int) -> str:
    lines = [header]
    for loc in locs[:max_results]:
        snippet = str(loc.get("snippet") or "").strip()
        suffix = f"  {snippet}" if snippet else ""
        lines.append(f"- {loc.get('path')}:{loc.get('line')}:{loc.get('col')}{suffix}")
    if len(locs) > max_results:
        lines.append(f"... (truncated at {max_results} locations)")
    if not locs:
        lines.append("- (none)")
    return "\n".join(lines)


def _format_rename_preview(
    preview: dict[str, Any], backend: str, old_name: str, new_name: str, *, approximate: bool = False
) -> str:
    approx = ", approximate AST fallback" if approximate else ""
    lines = [
        f"Read-only rename preview: {old_name or '<cursor>'} -> {new_name} "
        f"(backend: {backend}{approx}; files={preview.get('file_count', 0)}, "
        f"edits={preview.get('edit_count', 0)}; no files modified)"
    ]
    if not preview.get("applicable"):
        lines.append("Rename is not applicable at this position.")
        return "\n".join(lines)
    for f in preview.get("files", []):
        for e in f.get("edits", []):
            lines.append(
                f"- {f.get('path')}:{e.get('start_line')}:{e.get('start_col')} -> "
                f"{e.get('new_text', new_name)}"
            )
    return "\n".join(lines)


async def _code_symbols(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    symbol = str(args.get("symbol") or "").strip()
    raw_action = str(args.get("action") or "definition").strip().lower()
    raw_mode = str(args.get("mode") or "").strip().lower()
    subpath = str(args.get("path") or ".").strip() or "."
    max_results = _opt_int(args, "max_results", 100, lo=1, hi=500)
    line = _opt_int(args, "line", 0, lo=0, hi=10_000_000)
    column = _opt_int(args, "column", 1, lo=1, hi=1_000_000)
    new_name = str(args.get("new_name") or "").strip()
    deny_dirs = getattr(ctx, "deny_data_dirs", ()) or None

    if raw_mode:
        # Backward compatibility: mode="definition" without a cursor stays the legacy AST definitions alias.
        mode = "definitions" if (raw_mode == "definition" and line <= 0) else raw_mode
    else:
        mode = "references" if raw_action in {"reference", "references"} else "definitions"
    allowed_modes = {
        "definitions", "references", "all", "callers", "impact",
        "hover", "definition", "rename_preview",
    }
    if mode not in allowed_modes:
        return ToolExecutionResult(
            output=(
                "Error: 'mode' must be 'definitions', 'references', 'all', 'callers', 'impact', "
                "'hover', 'definition', or 'rename_preview'."
            ),
            is_error=True,
        )

    lsp_mode = ""
    if mode in {"hover", "definition", "rename_preview"}:
        lsp_mode = mode
    elif mode == "references" and line > 0:
        lsp_mode = "references"
    legacy_needs_symbol = (
        mode in {"definitions", "all", "callers", "impact"}
        or (mode == "references" and not lsp_mode)
    )
    if legacy_needs_symbol and not symbol:
        return ToolExecutionResult(output="Error: 'symbol' name is required.", is_error=True)

    if lsp_mode:
        ws = ctx.workspace_root
        try:
            lsp_target = resolve_safe_path(ws, subpath)
        except PermissionError as exc:
            return ToolExecutionResult(
                output=f"Error: {redact_text(str(exc))}",
                is_error=True,
                metadata={"symbol": symbol, "mode": mode, "backend": "rejected"},
            )
        secret_err = _check_resolved_secret_path(lsp_target, subpath, ctx)
        if secret_err:
            return ToolExecutionResult(
                output=secret_err,
                is_error=True,
                metadata={"symbol": symbol, "mode": mode, "backend": "rejected"},
            )
        if subpath in {"", "."} or lsp_target.is_dir():
            return ToolExecutionResult(
                output=f"Error: mode='{mode}' requires 'path' to point to a workspace file.",
                is_error=True,
            )
        if line < 1:
            return ToolExecutionResult(
                output=f"Error: mode='{mode}' requires a 1-based 'line' number.",
                is_error=True,
            )
        if lsp_mode == "rename_preview" and not new_name:
            return ToolExecutionResult(
                output="Error: mode='rename_preview' requires 'new_name'.",
                is_error=True,
            )
        mgr = getattr(ctx, "lsp_manager", None)
        if mgr is None:
            from forge_agent.lsp.manager import get_lsp_manager

            mgr = get_lsp_manager()
        try:
            if lsp_mode == "hover":
                hover = await lsp_hover(
                    ws, subpath, line, column, lsp_manager=mgr, deny_data_dirs=deny_dirs or None
                )
                if hover is None:
                    return ToolExecutionResult(
                        output=f"No hover information at {subpath}:{line}:{column} (backend: lsp).",
                        metadata={
                            "symbol": symbol, "action": "hover", "mode": mode, "backend": "lsp",
                            "hit_count": 0, "hover": None,
                        },
                    )
                contents = redact_text(str(hover.get("contents") or ""))
                out = (
                    f"[Hover] {hover.get('path', subpath)}:{line}:{column} (backend: lsp)\n{contents}"
                )
                return ToolExecutionResult(
                    output=out,
                    metadata={
                        "symbol": symbol, "action": "hover", "mode": mode, "backend": "lsp",
                        "hit_count": 1, "hover": hover,
                        "secrets_redacted": int(hover.get("secrets_redacted", 0) or 0),
                    },
                )
            if lsp_mode in {"definition", "references"}:
                if lsp_mode == "definition":
                    locs = await lsp_definition(
                        ws, subpath, line, column, lsp_manager=mgr, deny_data_dirs=deny_dirs or None
                    )
                else:
                    locs = await lsp_references(
                        ws, subpath, line, column, lsp_manager=mgr, deny_data_dirs=deny_dirs or None
                    )
                red_total = sum(int(loc.get("secrets_redacted", 0) or 0) for loc in locs)
                label = "definition" if lsp_mode == "definition" else "reference"
                header = (
                    f"[LSP {label}] {subpath}:{line}:{column} — {len(locs)} location(s) (backend: lsp)"
                )
                return ToolExecutionResult(
                    output=_format_lsp_locations(locs, header, max_results),
                    metadata={
                        "symbol": symbol, "action": lsp_mode, "mode": mode, "backend": "lsp",
                        "hit_count": len(locs), "hits": locs, "secrets_redacted": red_total,
                    },
                )
            preview = await lsp_rename_preview(
                ws, subpath, line, column, new_name, lsp_manager=mgr, deny_data_dirs=deny_dirs or None
            )
            old_name = symbol or identifier_at_position(
                ws, subpath, line, column, deny_data_dirs=deny_dirs
            )
            return ToolExecutionResult(
                output=_format_rename_preview(preview, "lsp", old_name, new_name),
                metadata={
                    "symbol": symbol, "action": "rename_preview", "mode": mode, "backend": "lsp",
                    "applicable": bool(preview.get("applicable")),
                    "file_count": int(preview.get("file_count", 0) or 0),
                    "edit_count": int(preview.get("edit_count", 0) or 0),
                    "files": preview.get("files", []),
                    "changes": preview.get("changes", {}),
                    "new_name": new_name,
                    "read_only": True,
                    "preview": preview,
                },
            )
        except PermissionError as exc:
            return ToolExecutionResult(
                output=f"Error: {redact_text(str(exc))}",
                is_error=True,
                metadata={"symbol": symbol, "mode": mode, "backend": "rejected"},
            )
        except FileNotFoundError as exc:
            return ToolExecutionResult(
                output=f"Error: {redact_text(str(exc))}",
                is_error=True,
                metadata={"symbol": symbol, "mode": mode, "backend": "lsp"},
            )
        except ValueError as exc:
            return ToolExecutionResult(
                output=f"Error: {redact_text(str(exc))}",
                is_error=True,
                metadata={"symbol": symbol, "mode": mode, "backend": "lsp"},
            )
        except Exception as exc:
            # No binary / circuit open / timeout / protocol error: seamlessly degrade to the AST engine.
            reason = redact_text(f"{type(exc).__name__}: {exc}")[:220]
            try:
                if lsp_mode == "hover":
                    fb = ast_fallback_hover(
                        ws, subpath, line, column, symbol=symbol, deny_data_dirs=deny_dirs
                    )
                    out = (
                        f"[Hover fallback] {fb.get('path')}:{line}:{column} "
                        f"(backend: ast_fallback; LSP unavailable: {reason})\n{fb.get('contents', '')}"
                    )
                    return ToolExecutionResult(
                        output=out,
                        metadata={
                            "symbol": symbol, "action": "hover", "mode": mode, "backend": "ast_fallback",
                            "reason": reason, "hit_count": 1 if fb.get("contents") else 0,
                            "hover": fb, "secrets_redacted": int(fb.get("secrets_redacted", 0) or 0),
                        },
                    )
                if lsp_mode in {"definition", "references"}:
                    locs = ast_fallback_locations(
                        ws, subpath, line, column,
                        action="references" if lsp_mode == "references" else "definition",
                        symbol=symbol, max_results=max_results, deny_data_dirs=deny_dirs,
                    )
                    red_total = sum(int(loc.get("secrets_redacted", 0) or 0) for loc in locs)
                    label = "definition" if lsp_mode == "definition" else "reference"
                    header = (
                        f"[LSP {label} fallback] {subpath}:{line}:{column} — {len(locs)} location(s) "
                        f"(backend: ast_fallback; LSP unavailable: {reason})"
                    )
                    return ToolExecutionResult(
                        output=_format_lsp_locations(locs, header, max_results),
                        metadata={
                            "symbol": symbol, "action": lsp_mode, "mode": mode, "backend": "ast_fallback",
                            "reason": reason, "hit_count": len(locs), "hits": locs,
                            "secrets_redacted": red_total,
                        },
                    )
                preview = ast_fallback_rename_preview(
                    ws, subpath, line, column, new_name, symbol=symbol, deny_data_dirs=deny_dirs
                )
                old_name = symbol or identifier_at_position(
                    ws, subpath, line, column, deny_data_dirs=deny_dirs
                )
                return ToolExecutionResult(
                    output=_format_rename_preview(preview, "ast_fallback", old_name, new_name, approximate=True),
                    metadata={
                        "symbol": symbol, "action": "rename_preview", "mode": mode, "backend": "ast_fallback",
                        "reason": reason,
                        "applicable": bool(preview.get("applicable")),
                        "file_count": int(preview.get("file_count", 0) or 0),
                        "edit_count": int(preview.get("edit_count", 0) or 0),
                        "files": preview.get("files", []),
                        "changes": preview.get("changes", {}),
                        "new_name": new_name,
                        "read_only": True,
                        "approximate": True,
                        "preview": preview,
                    },
                )
            except Exception as fb_exc:
                return ToolExecutionResult(
                    output=f"Error: LSP unavailable ({reason}) and AST fallback failed ({fb_exc}).",
                    is_error=True,
                    metadata={"symbol": symbol, "mode": mode, "backend": "ast_fallback"},
                )

    if mode in {"definitions", "references"}:
        action = "definition" if mode == "definitions" else "references"
        raw_hits = find_symbols(
            ctx.workspace_root,
            symbol,
            action=action,
            subpath=subpath,
            max_results=max_results + 1,
            deny_data_dirs=deny_dirs,
        )
        truncated = len(raw_hits) > max_results
        hits = raw_hits[:max_results]
        if not hits:
            return ToolExecutionResult(
                output=f"No {action} hits found for symbol '{symbol}' under '{subpath}'.",
                metadata={
                    "symbol": symbol, "action": action, "mode": mode, "hit_count": 0,
                    "truncated": False, "backend": "ast",
                },
            )
        header = f"Found {len(hits)}{'+' if truncated else ''} {action} hit(s) for '{symbol}':"
        lines = [header] + [f"- {h.format_line()}" for h in hits]
        if truncated:
            lines.append(f"... (truncated at {max_results} hits; narrow 'path' or raise 'max_results' up to 500)")
        return ToolExecutionResult(
            output="\n".join(lines),
            metadata={
                "symbol": symbol, "action": action, "mode": mode,
                "hit_count": len(hits), "truncated": truncated, "backend": "ast",
            },
        )

    if mode == "all":
        defs = find_symbols(
            ctx.workspace_root,
            symbol,
            action="definition",
            subpath=subpath,
            max_results=max_results,
            deny_data_dirs=deny_dirs,
        )
        refs = find_symbols(
            ctx.workspace_root,
            symbol,
            action="references",
            subpath=subpath,
            max_results=max_results,
            deny_data_dirs=deny_dirs,
        )
        combined = (defs + refs)[:max_results]
        lines = [f"Symbol summary for '{symbol}' ({len(defs)} definition(s), {len(refs)} reference(s)):"]
        lines.extend(f"- {h.format_line()}" for h in combined)
        return ToolExecutionResult(
            output="\n".join(lines),
            metadata={
                "symbol": symbol, "action": "all", "mode": "all", "backend": "ast",
                "definition_count": len(defs), "reference_count": len(refs),
                "hit_count": len(combined), "hits": [h.to_dict() for h in combined],
            },
        )

    if mode == "callers":
        cap = min(200, max_results)
        callers = find_callers(
            ctx.workspace_root, symbol, max_results=cap, subpath=subpath, deny_data_dirs=deny_dirs
        )
        if not callers:
            return ToolExecutionResult(
                output=f"No call sites found for symbol '{symbol}' under '{subpath}'.",
                metadata={
                    "symbol": symbol, "action": "callers", "mode": "callers",
                    "hit_count": 0, "hits": [], "backend": "ast",
                },
            )
        lines = [f"Found {len(callers)} call site(s) for '{symbol}':"]
        lines.extend(f"- {h.format_line()}" for h in callers)
        return ToolExecutionResult(
            output="\n".join(lines),
            metadata={
                "symbol": symbol, "action": "callers", "mode": "callers", "backend": "ast",
                "hit_count": len(callers), "hits": [h.to_dict() for h in callers],
            },
        )

    # mode == "impact"
    depth = _opt_int(args, "depth", 2, lo=1, hi=4)
    max_nodes = _opt_int(args, "max_nodes", 40, lo=5, hi=100)
    impact = await asyncio.to_thread(
        trace_symbol_impact,
        ctx.workspace_root,
        symbol,
        depth=depth,
        max_nodes=max_nodes,
        subpath=subpath,
        deny_data_dirs=deny_dirs,
    )
    return ToolExecutionResult(
        output=str(impact["text"]),
        metadata={
            "symbol": symbol,
            "action": "impact",
            "mode": "impact",
            "backend": "ast",
            "depth": impact["depth"],
            "test_files": impact["test_files"],
            "caller_count": len(impact["nodes"]),
            "impact": impact,
        },
    )


_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@:{}-]{1,120}$")


async def _git_inspect(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Shell-free, read-only Git inspection tool safe for Plan/Ask/Debug/Code modes."""
    action = str(args.get("action", "status")).strip().lower()
    if action not in {"status", "diff", "log", "show", "branch", "blame"}:
        return ToolExecutionResult(
            output=f"Error: unsupported action '{action}'. Use one of: status, diff, log, show, branch, blame.",
            is_error=True,
        )

    ref = str(args.get("ref", "")).strip()
    if ref:
        if ref.startswith("-") or not _SAFE_GIT_REF_RE.match(ref):
            return ToolExecutionResult(
                output=f"Error: invalid or unsafe git ref '{ref}' (must not start with '-').",
                is_error=True,
            )
        if ":" in ref:
            from forge_agent.core.hooks import _path_resolves_in_dirs, matches_denied_secret_path

            deny_dirs = tuple(Path(p) for p in (getattr(ctx, "deny_data_dirs", ()) or ()))
            allow_container = bool(getattr(ctx, "allow_container_secrets", False))
            ref_parts = [p.strip().rstrip(". ") for p in ref.split(":") if p.strip()]
            ref_parts.append(ref.rsplit(":", 1)[1].strip().rstrip(". "))
            for ref_path in ref_parts:
                blocked_ref = (
                    _path_resolves_in_dirs(ref_path, deny_dirs, workspace_root=ctx.workspace_root)
                    if allow_container
                    else matches_denied_secret_path(
                        ref_path, extra_deny_dirs=deny_dirs, workspace_root=ctx.workspace_root
                    )
                )
                if blocked_ref:
                    return ToolExecutionResult(
                        output=f"Error: git_inspect ref '{ref}' targeting sensitive secret path is blocked.",
                        is_error=True,
                    )

    rel_path = str(args.get("path", "")).strip()
    safe_rel = ""
    if rel_path and rel_path != ".":
        try:
            target = resolve_safe_path(ctx.workspace_root, rel_path)
            if err := _check_resolved_secret_path(target, rel_path, ctx):
                return ToolExecutionResult(output=err, is_error=True)
            safe_rel = str(target.relative_to(ctx.workspace_root.resolve())).replace("\\", "/")
        except (PermissionError, ValueError) as exc:
            return ToolExecutionResult(output=f"Error: invalid path '{rel_path}': {exc}", is_error=True)

    staged = bool(args.get("staged", False))
    max_count = _opt_int(args, "max_count", 25, lo=1, hi=200)

    # `--no-pager` prevents external pager execution; `--no-optional-locks` keeps this read-only tool
    # from taking/writing `.git/index.lock`; `--no-ext-diff`/`--no-textconv` prevent repo-configured
    # external diff/textconv commands from executing arbitrary scripts in Plan/read-only mode.
    # `-c core.fsmonitor=false` is mandatory: `git status` executes a repo-configured fsmonitor hook
    # even with `--no-optional-locks`, which would be a zero-approval RCE via read-only git_inspect.
    cmd: list[str] = [
        "git", "--no-pager", "--no-optional-locks",
        "-c", "pager.diff=false", "-c", "core.fsmonitor=false",
        "-C", str(ctx.workspace_root),
    ]
    if action == "status":
        cmd.extend(["status", "--short", "--branch"])
        if safe_rel:
            cmd.extend(["--", safe_rel])
    elif action == "diff":
        cmd.extend(["diff", "--no-ext-diff", "--no-textconv"])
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
        show_patch = bool(args.get("patch", False))
        cmd.extend(["show", "--no-ext-diff", "--no-textconv", "--patch" if show_patch else "--stat", ref or "HEAD"])
        if safe_rel:
            cmd.extend(["--", safe_rel])
    elif action == "branch":
        cmd.extend(["branch", "--list", "--verbose"])
    elif action == "blame":
        if not safe_rel:
            return ToolExecutionResult(output="Error: action='blame' requires a relative file 'path'.", is_error=True)
        cmd.extend(["blame", "--no-textconv", "--date=short"])
        start_ln = args.get("start_line")
        if start_ln is not None and not isinstance(start_ln, bool):
            s_i = _opt_int(args, "start_line", 1, lo=1)
            e_i = _opt_int(args, "end_line", s_i + 80, lo=s_i)
            cmd.extend(["-L", f"{s_i},{e_i}"])
        if ref:
            cmd.append(ref)
        cmd.extend(["--", safe_rel])

    proc = None
    git_max_bytes = 4 * 1024 * 1024
    stdout_trunc = False
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=build_scrubbed_env(),
        )
        (stdout_b, stdout_trunc), (stderr_b, _) = await asyncio.wait_for(
            asyncio.gather(
                _read_bounded_stream(proc.stdout, git_max_bytes),
                _read_bounded_stream(proc.stderr, 256 * 1024),
            ),
            timeout=30.0,
        )
        if stdout_trunc and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except FileNotFoundError:
        return ToolExecutionResult(output="Error: `git` CLI is not installed on this host.", is_error=True)
    except asyncio.CancelledError:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
        raise
    except asyncio.TimeoutError:
        if proc is not None:
            try:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
        return ToolExecutionResult(output=f"Error: git {action} timed out after 30s.", is_error=True)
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
    if not stdout_trunc and proc.returncode != 0:
        return ToolExecutionResult(
            output=f"git {action} failed (exit {proc.returncode}): {stderr_s or stdout_s}",
            is_error=True,
            metadata={"action": action, "exit_code": proc.returncode},
        )
    if stdout_trunc:
        stdout_s += "\n... [git output truncated at 4MB cap]"
    if not stdout_s:
        stdout_s = f"(no output for `git {action}`)"
    return ToolExecutionResult(
        output=stdout_s,
        metadata={"action": action, "ref": ref, "path": safe_rel, "truncated": stdout_trunc},
    )


_BROWSER_ACTIONS: tuple[str, ...] = (
    "open",
    "click",
    "fill",
    "snapshot",
    "console",
    "network",
    "screenshot",
    "close",
)
_BROWSER_MAX_OUTPUT_CHARS = 8000
_BROWSER_INSTALL_HINT = (
    "Install Playwright with `pip install playwright` and then "
    "`python -m playwright install chromium`."
)


def _browser_failure_metadata(action: str, backend: str) -> dict[str, Any]:
    return {
        "action": action,
        "ok": False,
        "backend": backend,
        "secrets_redacted": 0,
        "blocked_requests": 0,
    }


async def _browser_inspect(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    """Route the 8 local-only browser actions to the shared BrowserSessionManager."""
    raw_action = str(args.get("action") or "").strip().lower()
    safe_raw_action = redact_text(raw_action)[:64]
    if raw_action not in _BROWSER_ACTIONS:
        return ToolExecutionResult(
            output=(
                f"Error: 'action' must be one of {', '.join(_BROWSER_ACTIONS)} "
                f"(got '{safe_raw_action or '(empty)'}')."
            ),
            is_error=True,
            metadata=_browser_failure_metadata(safe_raw_action, "invalid_arguments"),
        )
    action = raw_action

    url = str(args.get("url") or "").strip()
    selector = str(args.get("selector") or "").strip()
    raw_text = args.get("text")
    text = "" if raw_text is None else str(raw_text)
    timeout_ms = _opt_int(args, "timeout_ms", 5000, lo=250, hi=30000)
    full_page = _opt_bool(args, "full_page", False)

    if action == "open" and not url:
        return ToolExecutionResult(
            output=(
                "Error: action='open' requires a non-empty local 'url' "
                "(e.g. 'http://127.0.0.1:8000/' or 'http://localhost:3000/')."
            ),
            is_error=True,
            metadata=_browser_failure_metadata(action, "invalid_arguments"),
        )
    if action in {"click", "fill"} and not selector:
        return ToolExecutionResult(
            output=f"Error: action='{action}' requires a non-empty CSS 'selector'.",
            is_error=True,
            metadata=_browser_failure_metadata(action, "invalid_arguments"),
        )

    # Lazy import keeps builtin tooling importable even when the optional browser module is absent.
    try:
        from forge_agent.core.browser_session import (
            BrowserPolicyError,
            BrowserUnavailableError,
            get_browser_manager,
        )
    except ImportError as exc:
        return ToolExecutionResult(
            output=(
                f"Error: browser automation is unavailable ({redact_text(str(exc))[:200]}). "
                f"{_BROWSER_INSTALL_HINT}"
            ),
            is_error=True,
            metadata=_browser_failure_metadata(action, "browser_unavailable"),
        )

    session_key = f"{ctx.session_id}:{ctx.run_id}"
    try:
        result = await get_browser_manager().execute(
            session_key,
            action,
            workspace_root=ctx.workspace_root,
            url=url,
            selector=selector,
            text=text,
            timeout_ms=timeout_ms,
            full_page=full_page,
        )
    except asyncio.CancelledError:
        raise
    except BrowserPolicyError as exc:
        return ToolExecutionResult(
            output=f"Error: {redact_text(str(exc))}",
            is_error=True,
            metadata=_browser_failure_metadata(action, "browser_policy_denied"),
        )
    except BrowserUnavailableError as exc:
        return ToolExecutionResult(
            output=(
                f"Error: browser automation is unavailable: {redact_text(str(exc))}. "
                f"{_BROWSER_INSTALL_HINT}"
            ),
            is_error=True,
            metadata=_browser_failure_metadata(action, "browser_unavailable"),
        )
    except Exception as exc:
        return ToolExecutionResult(
            output=(
                f"Error: browser_inspect action='{action}' failed: "
                f"{redact_text(f'{type(exc).__name__}: {exc}')[:500]}"
            ),
            is_error=True,
            metadata=_browser_failure_metadata(action, "browser_error"),
        )

    if not isinstance(result, dict):
        result = {
            "ok": False,
            "error": f"unexpected browser result type: {type(result).__name__}",
        }
    ok = bool(result.get("ok", False))
    try:
        secrets_redacted = max(0, int(result.get("secrets_redacted") or 0))
    except (TypeError, ValueError):
        secrets_redacted = 0
    blocked_requests = result.get("blocked_requests", 0)
    if blocked_requests is None:
        blocked_requests = 0

    try:
        rendered = json.dumps(result, ensure_ascii=False, indent=2, default=str)
    except (TypeError, ValueError):
        rendered = json.dumps(
            {"ok": ok, "error": "browser result could not be serialized"},
            ensure_ascii=False,
            indent=2,
        )
    # Defense in depth: the session layer redacts too; redact_text is idempotent, so only
    # any residual credential patterns (if a session ever misses one) increase the count.
    rendered, residual_redacted = redact_secrets(rendered)
    total_redacted = secrets_redacted + int(residual_redacted)
    if len(rendered) > _BROWSER_MAX_OUTPUT_CHARS:
        notice = f"\n... [truncated at {_BROWSER_MAX_OUTPUT_CHARS} chars]"
        rendered = rendered[: _BROWSER_MAX_OUTPUT_CHARS - len(notice)] + notice

    raw_backend = result.get("backend")
    backend = str(raw_backend) if raw_backend else ("playwright" if ok else "browser_error")
    return ToolExecutionResult(
        output=rendered,
        is_error=not ok,
        metadata={
            "action": action,
            "ok": ok,
            "backend": backend,
            "secrets_redacted": total_redacted,
            "blocked_requests": blocked_requests,
        },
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
                    "end_line": {"type": "integer", "description": "1-based inclusive end line (defaults to start_line + 499)."},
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
            description="Apply a search-and-replace edit to an existing file (set replace_all=true to replace all occurrences) and return a unified diff.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path."},
                    "old_text": {"type": "string", "description": "Exact snippet to replace."},
                    "new_text": {"type": "string", "description": "Replacement text."},
                    "replace_all": {
                        "type": "boolean",
                        "description": "Replace every occurrence of old_text in the file (default false).",
                    },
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
            description="Search files in the workspace using regex or fixed strings with optional file glob, case-insensitivity, context lines, or files-only mode.",
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Regex or text pattern."},
                    "path": {"type": "string", "description": "Optional directory or file path (default '.')."},
                    "glob": {"type": "string", "description": "Optional file glob filter (e.g. '*.py', 'src/**/*.ts')."},
                    "case_insensitive": {"type": "boolean", "description": "Ignore case when matching (default false)."},
                    "fixed_strings": {"type": "boolean", "description": "Treat pattern as literal substring (default false)."},
                    "context_lines": {"type": "integer", "description": "Surrounding context lines to include (0..5, default 0)."},
                    "files_only": {"type": "boolean", "description": "Return only matching file paths (default false)."},
                    "max_results": {"type": "integer", "description": "Max matching lines/files (default 100, max 500)."},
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
                    "max_files": {"type": "integer", "description": "Max files to include (default 40, max 120)."},
                    "max_chars": {"type": "integer", "description": "Max characters to render (default 8000, max 30000)."},
                },
            },
            handler=_repo_map,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="codebase_search",
            description=(
                "Hybrid codebase search over an incremental SQLite index: AST/regex code chunks + "
                "FTS5 BM25 keyword recall (English and Chinese) fused with symbol-graph PageRank "
                "centrality. Automatically re-indexes changed files; secret files are never indexed. "
                "Returns ranked file:line ranges, symbols, scores, and redacted code snippets."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Natural-language concept question or symbol/keyword query.",
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative directory or file prefix to scope the search.",
                    },
                    "top_k": {
                        "type": "integer",
                        "description": "Max ranked code chunks to return (1..20, default 8).",
                    },
                },
                "required": ["query"],
            },
            handler=_codebase_search,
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
                    "max_results": {"type": "integer", "description": "Max files to return (default 200, max 1000)."},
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
                    "timeout": {"type": "integer", "description": "Timeout in seconds (default 30, max 600)."},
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
            description="Read recent or incremental (`since_line`) stdout/stderr lines and status of a background process.",
            parameters={
                "type": "object",
                "properties": {
                    "process_id": {"type": "string", "description": "Background process ID (e.g. bg_1234abcd)."},
                    "tail_lines": {"type": "integer", "description": "Number of lines to return (default 100, max 1000)."},
                    "since_line": {"type": "integer", "description": "Optional 0-based line cursor from previous next_line to read only new output."},
                },
                "required": ["process_id"],
            },
            handler=_process_output,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="process_list",
            description="List all background processes launched in the current run along with status and line counts.",
            parameters={"type": "object", "properties": {}},
            handler=_process_list,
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
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Optional per-analyzer timeout in seconds (5..60, default 25).",
                    },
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
                "IDE symbol navigation & impact graph (real LSP + AST fallback): locate definitions "
                "('definition' or mode='definitions'), usages (action='references' or mode='references'), "
                "exact call sites (mode='callers'), or 2-hop cross-file caller impact + related test files "
                "(mode='impact'). For file-level semantic queries pass 'path' to a file plus 1-based 'line' "
                "and 'column': mode='hover' (type signature), mode='definition', mode='references', or "
                "mode='rename_preview' with 'new_name' (read-only preview, never edits files). Falls back to "
                "the AST engine when no LSP server is installed or the circuit breaker is open."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["definition", "references"],
                        "description": "Legacy navigation action (ignored when 'mode' is provided).",
                    },
                    "mode": {
                        "type": "string",
                        "enum": [
                            "definitions", "references", "all", "callers", "impact",
                            "hover", "definition", "rename_preview",
                        ],
                        "description": (
                            "Query mode: 'callers' lists call sites with scope; 'impact' traces multi-hop callers "
                            "and related tests; 'hover'/'definition'/'references'/'rename_preview' use the real "
                            "LSP backend at 'path'+'line'+'column' (AST fallback if unavailable)."
                        ),
                    },
                    "line": {
                        "type": "integer",
                        "description": "1-based line number for LSP modes (hover/definition/references/rename_preview).",
                    },
                    "column": {
                        "type": "integer",
                        "description": "1-based column number for LSP modes (default 1).",
                    },
                    "new_name": {
                        "type": "string",
                        "description": "New identifier for mode='rename_preview' (read-only preview).",
                    },
                    "depth": {
                        "type": "integer",
                        "description": "For mode='impact', caller chain depth (default 2, max 4).",
                    },
                    "max_nodes": {
                        "type": "integer",
                        "description": "For mode='impact', maximum caller nodes to trace (default 40).",
                    },
                    "symbol": {
                        "type": "string",
                        "description": "Exact symbol name (function, class, method, or variable).",
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative directory or file scope (default '.').",
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Optional max symbol hits to return (1..500, default 100).",
                    },
                },
                "required": [],
            },
            handler=_code_symbols,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="git_inspect",
            description=(
                "Shell-free, read-only Git repository inspection (`status`, `diff`, `log`, `show`, `branch`, `blame`). "
                "Safe in Plan/Ask/Debug/Code modes without invoking `run_bash`."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "diff", "log", "show", "branch", "blame"],
                        "description": "Read-only git operation to perform (default 'status').",
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional relative file or directory path filter (required for 'blame').",
                    },
                    "ref": {
                        "type": "string",
                        "description": "Optional git commit SHA, branch, or range (e.g. 'HEAD~1', 'main..HEAD').",
                    },
                    "staged": {
                        "type": "boolean",
                        "description": "For action='diff', inspect staged index changes (`--cached`).",
                    },
                    "patch": {
                        "type": "boolean",
                        "description": "For action='show', return full commit patch instead of --stat (default false).",
                    },
                    "start_line": {
                        "type": "integer",
                        "description": "For action='blame', optional 1-based start line.",
                    },
                    "end_line": {
                        "type": "integer",
                        "description": "For action='blame', optional 1-based inclusive end line.",
                    },
                    "max_count": {
                        "type": "integer",
                        "description": "For action='log', number of commits to show (1..200, default 25).",
                    },
                },
            },
            handler=_git_inspect,
            read_only=True,
        )
    )
    registry.register(
        Tool(
            name="browser_inspect",
            description=(
                "Interactive local-only browser self-check for frontend debugging (headless Playwright). "
                "Only http(s) URLs on localhost / 127.0.0.1 / [::1] are allowed; external hosts, cloud "
                "metadata and file:// URLs are denied, and cross-origin subresources are blocked. "
                "Actions: 'open' navigates to a local URL and starts capturing console errors/warnings/logs "
                "and failed network requests (status>=400); 'snapshot' returns a compact redacted summary of "
                "visible interactive elements; 'click' clicks a CSS selector; 'fill' types 'text' into a CSS "
                "selector; 'console' returns captured console entries; 'network' returns failed requests with "
                "sensitive headers scrubbed; 'screenshot' saves a PNG under .forge/browser_shots and returns "
                "path, dimensions and SHA-256; 'close' closes the session browser context."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["open", "click", "fill", "snapshot", "console", "network", "screenshot", "close"],
                        "description": "Browser action to perform.",
                    },
                    "url": {
                        "type": "string",
                        "description": "Local http(s) URL for action='open' (default '').",
                    },
                    "selector": {
                        "type": "string",
                        "description": "CSS selector for action='click' or 'fill' (default '').",
                    },
                    "text": {
                        "type": "string",
                        "description": "Text to type into 'selector' for action='fill' (may be empty; default '').",
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "description": "Per-action timeout in milliseconds (250..30000, default 5000).",
                        "minimum": 250,
                        "maximum": 30000,
                        "default": 5000,
                    },
                    "full_page": {
                        "type": "boolean",
                        "description": "For action='screenshot', capture the full scrollable page (default false).",
                    },
                },
                "required": ["action"],
            },
            handler=_browser_inspect,
            read_only=False,
        )
    )
    registry.register(build_web_fetch_tool())
    return registry
