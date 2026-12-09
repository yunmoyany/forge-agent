"""Minimal high-leverage built-in toolset: read, write, edit, grep, bash."""

from __future__ import annotations

import ast
import difflib
import fnmatch
import inspect
import re
from pathlib import Path
from typing import Any

from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.repomap import build_repo_map
from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry
from forge_agent.tools.web_fetch import build_web_fetch_tool

IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".forge"}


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

    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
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
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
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


async def _grep_search(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
    pattern = str(args.get("pattern", "")).strip()
    subpath = str(args.get("path", ".")).strip() or "."
    max_results = min(100, max(1, int(args.get("max_results", 40))))
    if not pattern:
        return ToolExecutionResult(output="Error: 'pattern' is required.", is_error=True)

    base = resolve_safe_path(ctx.workspace_root, subpath)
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
        return ToolExecutionResult(output=f"No matches found for '{pattern}' under '{subpath}'.")
    return ToolExecutionResult(
        output="\n".join(matches),
        metadata={"match_count": len(matches)},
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
    registry.register(build_web_fetch_tool())
    return registry
